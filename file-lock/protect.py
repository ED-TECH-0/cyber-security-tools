"""protect.py: File Lock on the command line.

    python3 protect.py lock data/payroll.csv                      locks it into data/payroll.csv.enc
    python3 protect.py unlock data/payroll.csv.enc -o copy.csv    unlocks it into copy.csv
    python3 protect.py info data/payroll.csv.enc                  shows the header, without a password
    python3 protect.py --demo                                     locks and unlocks a temporary sample
    python3 protect.py                                            opens the menu, in a terminal

It asks for the password without showing it. -p FILE reads it from the first line of a file instead, as the
practice commands do with data/passphrase.txt. Never type a password into the command itself: it would stay
in your terminal's history.

New flags: --json (one machine-readable object), --quiet (results and errors only), --no-color, --version.
The locking itself lives in filecrypt.py.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import secrets
import sys
import tempfile
import time
from pathlib import Path

from filecrypt import (DecryptError, HEADER_SIZE, ITERATIONS, KEY_SIZE, MAGIC, NONCE_SIZE, TAG_SIZE,
                       human_size, lock_file, read_header, unlock_file)
from ui import UI, __version__ as VERSION

MIN_PASSWORD = 8
TOOL = 'file-lock'
VERB = {'lock': 'lock', 'unlock': 'unlock', 'info': 'read the header', 'demo': 'run the demo'}
EXAMPLES = """examples:
  python3 protect.py lock data/payroll.csv -p data/passphrase.txt
  python3 protect.py unlock data/payroll.csv.enc -o copy.csv -p data/passphrase.txt
  python3 protect.py info data/payroll.csv.enc --json

without a command, in a terminal, a small menu opens; --demo locks and unlocks a temporary sample file."""


# ------------------------------------------------------------------------------ small helpers
def file_sha256(path) -> str:
    """The SHA-256 of a file, read in blocks so a big file is never held in memory twice."""
    digest = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def summary(action: str, src, dest, bytes_in, bytes_out, sha_in, sha_out,
            success: bool = True, error: str | None = None) -> dict:
    """The shape every --json summary has. It never contains a password or any part of the key."""
    payload = {
        'tool': TOOL,
        'action': action,
        'input': Path(src).as_posix() if src else None,
        'output': Path(dest).as_posix() if dest else None,
        'bytes_in': bytes_in,
        'bytes_out': bytes_out,
        'sha256_in': sha_in,
        'sha256_out': sha_out,
        'success': success,
    }
    if error:
        payload['error'] = error
    return payload


def get_password(args, confirm: bool) -> str:
    if args.password_file:
        lines = Path(args.password_file).read_text(encoding='utf-8').splitlines()
        password = lines[0] if lines else ''
    else:
        if not sys.stdin.isatty():
            raise ValueError('no password was given: add -p FILE, or run the command in a terminal to be asked')
        password = getpass.getpass('Password: ')
        if confirm and getpass.getpass('Again:    ') != password:
            raise ValueError('the two passwords are different')
    if confirm and len(password) < MIN_PASSWORD:
        raise ValueError(f'use a password of at least {MIN_PASSWORD} characters; four or more words are best')
    return password


# ------------------------------------------------------------------------------ the commands
def lock(args, ui: UI) -> int:
    src = Path(args.file)
    dest = args.dest = Path(args.out) if args.out else src.with_name(src.name + '.enc')
    password = get_password(args, confirm=True)
    start = time.perf_counter()
    done = lock_file(src, dest, password, args.rounds, args.force)
    seconds = time.perf_counter() - start
    if ui.as_json:
        ui.json(summary('lock', src, dest, done['size'], done['locked_size'],
                        done['sha256'], file_sha256(dest)))
        return 0
    ui.ok(f'locked {src.as_posix()} -> {dest.as_posix()} '
          f'({human_size(done["locked_size"])}, SHA-256 {done["sha256"]})')
    ui.detail('key', f'PBKDF2-HMAC-SHA256, {args.rounds:,} rounds, a new random salt ({seconds:.2f} s)')
    ui.detail('cipher', f'AES-{KEY_SIZE * 8}-GCM, a new random nonce, a {TAG_SIZE}-byte tag')
    ui.detail('note', 'the original is still there: delete it once the locked copy opens')
    return 0


def unlock(args, ui: UI) -> int:
    src = Path(args.file)
    dest = args.dest = Path(args.out) if args.out else (src.with_suffix('') if src.suffix == '.enc' else
                                                        src.with_name(src.name + '.unlocked'))
    password = get_password(args, confirm=False)
    done = unlock_file(src, dest, password, args.force)
    if ui.as_json:
        ui.json(summary('unlock', src, dest, src.stat().st_size, done['size'],
                        file_sha256(src), done['sha256']))
        return 0
    ui.ok(f'unlocked {src.as_posix()} -> {dest.as_posix()} '
          f'({human_size(done["size"])}, SHA-256 {done["sha256"]})')
    ui.detail('tag', 'matched: the password is right and nothing was changed')
    return 0


def info(args, ui: UI) -> int:
    src = Path(args.file)
    with open(src, 'rb') as f:                     # the header is all it needs: no password, no unlocking
        h = read_header(f.read(HEADER_SIZE + TAG_SIZE))
    total = src.stat().st_size
    locked = total - HEADER_SIZE - TAG_SIZE
    if ui.as_json:
        ui.json({
            'tool': TOOL,
            'action': 'info',
            'file': src.as_posix(),
            'magic': MAGIC.decode('ascii'),
            'version': h.version,
            'method': 'PBKDF2-HMAC-SHA256',
            'rounds': h.iterations,
            'salt_bytes': len(h.salt),
            'nonce_bytes': len(h.nonce),
            'header_bytes': HEADER_SIZE,
            'tag_bytes': TAG_SIZE,
            'file_bytes': total,
            'locked_bytes': locked,
            'success': True,
        })
        return 0
    ui.info(f'{src.as_posix()}: a File Lock file, format {h.version}, PBKDF2-HMAC-SHA256, '
            f'{h.iterations:,} rounds')
    ui.detail('salt', f'{h.salt.hex()} ({len(h.salt)} bytes)')
    ui.detail('nonce', f'{h.nonce.hex()} ({len(h.nonce)} bytes)')
    ui.detail('data', f'{locked:,} locked bytes and a {TAG_SIZE}-byte tag')
    return 0


def demo(ui: UI) -> int:
    """Lock and unlock a sample file in a temporary folder, compare the two SHA-256 values, clean up.

    The password is invented here, used in memory and never printed. The temporary folder is removed even
    when something fails, so nothing is ever left in the repository.
    """
    password = secrets.token_urlsafe(32)
    with tempfile.TemporaryDirectory(prefix='filelock-demo-') as folder_name:
        folder = Path(folder_name)
        src = folder / 'sample.txt'
        locked = folder / 'sample.txt.enc'
        restored = folder / 'restored.txt'
        src.write_text('File Lock demo\nA temporary file, locked and unlocked again.\n'
                       f'{secrets.token_hex(8)}\n', encoding='utf-8')
        if not ui.as_json:
            ui.status('info', f'demo folder {folder.as_posix()} (removed when the demo ends)',
                      essential=False)
        start = time.perf_counter()
        lock_file(src, locked, password, ITERATIONS)
        done = unlock_file(locked, restored, password)
        seconds = time.perf_counter() - start
        before, after = file_sha256(src), file_sha256(restored)
        same = before == after
        if ui.as_json:
            ui.json(summary('demo', src, restored, done['size'], done['size'],
                            before, after, success=same))
            return 0 if same else 1
        ui.ok(f'locked {src.name} -> {locked.name} ({human_size(locked.stat().st_size)}, SHA-256 {before})')
        ui.ok(f'unlocked {locked.name} -> {restored.name} ({human_size(done["size"])}, SHA-256 {after})')
        if not same:
            ui.error('demo failed: the unlocked copy does not match the original')
            ui.hint('this is a bug: please report it with the version printed by --version')
            return 1
        ui.ok(f'demo passed: the original and the unlocked copy have the same SHA-256 ({seconds:.2f} s)')
        return 0


# ------------------------------------------------------------------------------ the menu
MENU_LINES = (
    '1) Lock a file',
    '2) Unlock a .enc file',
    '3) Show info about a .enc file',
    '4) Run the demo in a temporary folder',
    '5) Quit',
)


def ask(prompt: str, default: str = '') -> str:
    suffix = f' [{default}]' if default else ''
    return input(f'{prompt}{suffix}: ').strip() or default


def menu(ui: UI) -> int:
    """A small menu, shown only when there is a terminal and no command was given."""
    ui.line('')
    ui.line(ui.paint(f'File Lock {VERSION}', 'bold'))
    ui.line('  Passwords are asked for, never shown. Ctrl-C quits.')
    while True:
        ui.line('')
        for item in MENU_LINES:
            ui.line(f'  {item}')
        try:
            choice = ask('Choose', '5')
        except (EOFError, KeyboardInterrupt):
            ui.line('')
            return 0
        if choice in ('5', 'q', 'quit', 'exit'):
            return 0
        if choice in ('1', 'lock'):
            file = ask('File to lock')
            if not file:
                ui.warn('no file given')
                continue
            out = ask('Save as', file + '.enc')
            password_file = ask('Password file (blank to type it)')
            rounds = ask('PBKDF2 rounds', f'{ITERATIONS:,}')
            try:
                rounds = str(int(rounds.replace(',', '').replace('_', '')))
            except ValueError:
                ui.warn(f'{rounds!r} is not a number: using {ITERATIONS:,} rounds')
                rounds = str(ITERATIONS)
            argv = ['lock', file, '-o', out, '--rounds', rounds]
            if password_file:
                argv += ['-p', password_file]
            main(argv)
        elif choice in ('2', 'unlock'):
            file = ask('File to unlock')
            if not file:
                ui.warn('no file given')
                continue
            path = Path(file)
            default_out = (path.with_suffix('') if path.suffix == '.enc'
                           else path.with_name(path.name + '.unlocked'))
            out = ask('Save as', default_out.as_posix())
            password_file = ask('Password file (blank to type it)')
            argv = ['unlock', file, '-o', out]
            if password_file:
                argv += ['-p', password_file]
            main(argv)
        elif choice in ('3', 'info'):
            file = ask('File to inspect')
            if not file:
                ui.warn('no file given')
                continue
            main(['info', file])
        elif choice in ('4', 'demo'):
            demo(ui)
        else:
            ui.warn(f'{choice!r} is not on the menu: choose 1 to 5')


# ------------------------------------------------------------------------------ the command line
def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument('--json', action='store_true', default=argparse.SUPPRESS,
                        help='print one JSON object instead of text')
    common.add_argument('-q', '--quiet', action='store_true', default=argparse.SUPPRESS,
                        help='only results and errors')
    common.add_argument('--no-color', action='store_true', default=argparse.SUPPRESS,
                        help='never use colour')

    parser = argparse.ArgumentParser(
        prog='protect.py',
        description='Lock a file with a password, and unlock it again.',
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        parents=[common],
    )
    parser.add_argument('--version', action='version', version=f'File Lock {VERSION}')
    parser.add_argument('--demo', action='store_true',
                        help='lock and unlock a temporary sample file, then report success')
    commands = parser.add_subparsers(dest='command', metavar='{lock,unlock,info,demo}')

    lock_cmd = commands.add_parser('lock', parents=[common], help='lock a file into FILE.enc',
                                   description='Lock a file into FILE.enc. The original is left alone.')
    lock_cmd.add_argument('file')
    lock_cmd.add_argument('-o', '--out', help='where to save (next to the file if not given)')
    lock_cmd.add_argument('-p', '--password-file', help='read the password from the first line of this file')
    lock_cmd.add_argument('--force', action='store_true', help='replace the output file if it exists')
    lock_cmd.add_argument('--rounds', type=int, default=ITERATIONS,
                          help=f'PBKDF2 rounds (default {ITERATIONS:,})')

    unlock_cmd = commands.add_parser('unlock', parents=[common], help='unlock a .enc file',
                                     description='Unlock a .enc file. Nothing is saved unless the tag matches.')
    unlock_cmd.add_argument('file')
    unlock_cmd.add_argument('-o', '--out', help='where to save (next to the file if not given)')
    unlock_cmd.add_argument('-p', '--password-file', help='read the password from the first line of this file')
    unlock_cmd.add_argument('--force', action='store_true', help='replace the output file if it exists')

    info_cmd = commands.add_parser('info', parents=[common], help='show the header of a .enc file',
                                   description='Show the header of a .enc file. No password is needed.')
    info_cmd.add_argument('file')

    commands.add_parser('demo', parents=[common], help='lock and unlock a temporary sample file',
                        description='Lock and unlock a temporary sample file, then check the SHA-256 values.')

    return parser


def fail(ui: UI, command: str | None, args, message: str, hint: str | None = None) -> int:
    """Report one error the friendly way, as text or as JSON, and return the exit code 1."""
    if ui.as_json:
        if command == 'info':
            ui.json({'tool': TOOL, 'action': 'info', 'file': Path(args.file).as_posix(),
                     'success': False, 'error': message})
        else:
            src = getattr(args, 'file', None)
            dest = getattr(args, 'dest', None) or src
            ui.json(summary(command or 'demo', src, dest, None, None, None, None,
                            success=False, error=message))
        return 1
    if message.startswith('Cannot unlock:'):
        ui.refusal(message, hint)
    else:
        ui.error(message)
        ui.hint(hint)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ui = UI(no_color=getattr(args, 'no_color', False), quiet=getattr(args, 'quiet', False),
            as_json=getattr(args, 'json', False))
    command = args.command

    try:
        if getattr(args, 'demo', False) or command == 'demo':
            return demo(ui)
        if command is None:
            if sys.stdin.isatty():
                return menu(ui)
            ui.line(f'File Lock {VERSION}: no command given')
            parser.print_help(ui.stream)
            return 2
        return {'lock': lock, 'unlock': unlock, 'info': info}[command](args, ui)
    except KeyboardInterrupt:
        ui.line('')
        ui.info('cancelled')
        return 130
    except DecryptError as err:
        return fail(ui, command, args, f'Cannot unlock: {str(err).rstrip(".")}.',
                    'check that -p points at the right passphrase file. Nothing was saved.')
    except FileExistsError:
        dest = getattr(args, 'dest', None) or Path(getattr(args, 'file', ''))
        return fail(ui, command, args, f'Not saved: {Path(dest).as_posix()} already exists.',
                    'choose another name with -o, or add --force to replace it.')
    except FileNotFoundError as err:
        where = Path(err.filename or getattr(args, 'file', '')).as_posix()
        return fail(ui, command, args, f'Cannot {VERB.get(command, 'run')}: there is no file at {where}',
                    'check the path: unlock and info read the locked .enc file.')
    except OSError as err:
        where = Path(getattr(err, 'filename2', None) or err.filename
                     or getattr(args, 'file', '')).as_posix()
        return fail(ui, command, args,
                    f'Cannot {VERB.get(command, 'run')}: {(err.strerror or str(err)).rstrip(".")} ({where}).',
                    'close the file in other programs, check the permissions, and try again.')
    except EOFError:
        return fail(ui, command, args, f'Cannot {VERB.get(command, 'run')}: no password was given.',
                    'add -p FILE, or run the command in a terminal to be asked.')
    except ValueError as err:
        message = f'Cannot {VERB.get(command, 'run')}: {str(err).rstrip(".")}.'
        hint = None
        if 'no password' not in message:
            hint = ('info reads only the 38-byte header: is this a File Lock .enc file?'
                    if command == 'info' else
                    'check the password file and the file path; --help lists every flag.')
        return fail(ui, command, args, message, hint)


if __name__ == '__main__':
    sys.exit(main())
