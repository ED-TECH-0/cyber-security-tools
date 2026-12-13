"""vault.py: Folder Vault on the command line.

    python vault.py lock data/company-docs my-vault        lock a whole folder into a new vault
    python vault.py verify my-vault                        open and check every file, writing nothing
    python vault.py restore my-vault restored              restore every file into a folder
    python vault.py compare data/company-docs restored     compare two folders file by file (SHA-256)
    python vault.py backup-key my-vault backups            copy the key file, and test the copy
    python vault.py rekey my-vault                         change the passphrase
    python vault.py info my-vault                          the key file's settings and the log, no passphrase
    python vault.py log my-vault                           the log as text, or --json for machines
    python vault.py --demo                                 lock and restore a synthetic tree in a temp folder

Run it with no command in a terminal for the interactive menu. It asks for the passphrase without showing it.
-p FILE reads it from the first line of a file instead, as the practice commands do with data/passphrase.txt.
Never type a passphrase into the command itself: it would stay in your terminal's history.

Global switches: --quiet keeps results and errors and drops decoration; --no-color turns colour off;
--version prints the version. compare and log also take --json. This file is done: your work is in keys.py
and store.py.
"""
from __future__ import annotations

import argparse
import getpass
import json
import secrets
import shutil
import sys
import tempfile
from pathlib import Path

from helpers import add_log, human_size, sha256_hex
from keys import WrongPassphrase, backup_key_file, read_key_file, rekey
from store import (Damaged, UnsafePath, compare_folders, lock_folder, restore_vault, scan, verify_vault)
from ui import TOOL, UI, VERSION, interactive

MIN_PASSPHRASE = 12

EXAMPLES = """examples:
  python vault.py lock data/company-docs my-vault -p data/passphrase.txt
  python vault.py restore my-vault restored -p data/passphrase.txt
  python vault.py compare data/company-docs restored --json

Run with no command in a terminal for the menu, and add --demo for a self-contained try-out."""

DEMO_FILES = {
    'README.txt': 'Folder Vault demo\nA synthetic tree, locked and restored in a temporary folder.\n',
    'notes/today.txt': 'one line from a synthetic tree\n',
    'notes/caf\u00e9.txt': 'a name with an accent, to prove paths survive\n',
    'data/table.csv': 'name,value\nalpha,1\nbeta,2\n',
    'nested/deep/empty.txt': '',
}

VERBS = {'lock': 'lock', 'verify': 'check the vault', 'restore': 'restore', 'compare': 'compare',
         'backup-key': 'back up the key file', 'rekey': 'change the passphrase', 'info': 'read the vault',
         'log': 'read the log'}


# ------------------------------------------------------------------------------ passphrases
def passphrase(file: str | None, confirm: bool, prompt: str = 'Passphrase: ') -> str:
    if file:
        lines = Path(file).read_text(encoding='utf-8').splitlines()
        text = lines[0] if lines else ''
    else:
        if not interactive():
            raise ValueError('no passphrase given: use -p FILE, or run in a terminal to be asked')
        try:
            text = getpass.getpass(prompt)
            if confirm and getpass.getpass('Again:      ') != text:
                raise ValueError('the two passphrases are different')
        except EOFError:
            raise ValueError('the passphrase was not given') from None
    if confirm and len(text) < MIN_PASSPHRASE:
        raise ValueError(f'use a passphrase of at least {MIN_PASSPHRASE} characters: four or more random words '
                         'are best')
    return text


# ------------------------------------------------------------------------------ commands
def show_problems(ui: UI, report) -> None:
    for message in report.damaged:
        ui.write(f'  Damaged    {message}')
    for message in report.unsafe:
        ui.write(f'  Unsafe     {message}')


def lock(args, ui: UI | None = None) -> int:
    ui = ui or UI()
    try:
        total = len(scan(args.folder)[0])
    except (OSError, ValueError):
        total = 0
    bar = ui.progress('locking', total)
    try:
        report = lock_folder(args.folder, args.vault, passphrase(args.passphrase_file, confirm=True),
                             progress=bar.update)
    finally:
        bar.close()
    vault = Path(args.vault).as_posix()
    ui.ok(f'Locked {report.files} files ({human_size(report.size)}) from {Path(args.folder).as_posix()} into '
          f'{vault}')
    ui.info(f'Keys       a new random data key, wrapped by your passphrase in {vault}/vault-key.json')
    ui.info('Files      each locked on its own under a random name, with a locked list: no names show')
    ui.info(f'Skipped    {", ".join(report.skipped) if report.skipped else "nothing: no links or other odd files"}')
    ui.info(f'Back up the key file now: python vault.py backup-key {vault} backups')
    return 0


def verify(args, ui: UI | None = None) -> int:
    ui = ui or UI()
    report = verify_vault(args.vault, passphrase(args.passphrase_file, confirm=False))
    vault = Path(args.vault).as_posix()
    if not report.damaged and not report.extra:
        ui.ok(f'{vault}: {report.files} of {report.files} files open, and every SHA-256 matches the manifest')
        return 0
    ui.warn(f'{vault}: {len(report.done)} of {report.files} files open and match')
    show_problems(ui, report)
    for name in report.extra:
        ui.write(f'  Unknown    objects/{name} is in no entry of the manifest')
    return 1


def restore(args, ui: UI | None = None) -> int:
    ui = ui or UI()
    bar = ui.progress('restoring')
    try:
        report = restore_vault(args.vault, args.folder, passphrase(args.passphrase_file, confirm=False),
                               args.force, progress=bar.update)
    finally:
        bar.close()
    folder = Path(args.folder).as_posix()
    if not report.damaged and not report.unsafe:
        ui.ok(f'restored {len(report.done)} files (SHA-256 verified)')
        ui.info(f'Restored {len(report.done)} of {report.files} files ({human_size(report.size)}) into {folder}')
        ui.info('Checked    every tag matched, and every SHA-256 matched the manifest')
        return 0
    ui.warn(f'Restored {len(report.done)} of {report.files} files ({human_size(report.size)}) into {folder}')
    show_problems(ui, report)
    ui.error('Nothing was written for those: a file that fails a check never comes out, not even in part.')
    return 1


def compare(args, ui: UI | None = None) -> int:
    ui = ui or UI()
    a, b = Path(args.a).as_posix(), Path(args.b).as_posix()
    result = compare_folders(args.a, args.b)
    same = len(result['same'])
    clean = not (result['different'] or result['only_a'] or result['only_b'])
    if getattr(args, 'json', False):
        payload = {'tool': TOOL, 'action': 'compare', 'same': same, 'missing': len(result['only_a']),
                   'extra': len(result['only_b']), 'changed': len(result['different']),
                   'files_compared': same + len(result['different'])}
        print(json.dumps(payload, separators=(',', ':')))
        return 0 if clean else 1
    if clean:
        ui.ok(f'{a} and {b}: {same} files in each, and all {same} have the same SHA-256')
        return 0
    ui.warn(f'{a} and {b}: {same} the same, {len(result["different"])} different, {len(result["only_a"])} only in '
            f'{a}, {len(result["only_b"])} only in {b}')
    for label, key in [('Different', 'different'), (f'Only in {a}', 'only_a'), (f'Only in {b}', 'only_b')]:
        for rel in result[key]:
            ui.detail(f'  {label}: {rel}')
    return 1


def backup_key(args, ui: UI | None = None) -> int:
    ui = ui or UI()
    key = Path(args.vault) / 'vault-key.json'
    copy, digest = backup_key_file(key, args.folder, passphrase(args.passphrase_file, confirm=False))
    add_log(args.vault, 'backup', f'a tested copy of vault-key.json, SHA-256 {digest[:8]}')
    ui.ok(f'Backed up {key.as_posix()} to {copy.as_posix()}')
    ui.info(f'SHA-256    {digest}')
    ui.info('Tested     the copy has the same SHA-256 as the key file, and opens with this passphrase')
    ui.info('Keep the copy off this computer, such as on a USB stick: without a key file, a vault is lost.')
    return 0


def change(args, ui: UI | None = None) -> int:
    ui = ui or UI()
    key = Path(args.vault) / 'vault-key.json'
    old = passphrase(args.passphrase_file, confirm=False, prompt='Old passphrase: ')
    new = passphrase(args.new_passphrase_file, confirm=True, prompt='New passphrase: ')
    if new == old:
        raise ValueError('the new passphrase is the same as the old one')
    rekey(key, old, new)
    add_log(args.vault, 'rekey', 'the same data key, wrapped with a new passphrase')
    ui.ok(f'Changed the passphrase of {key.as_posix()}')
    ui.info('Data key   the same key, wrapped again with a new salt and nonce: no locked file changed')
    ui.info('Backups    older key file copies still open with the old passphrase: back up the new one too')
    return 0


def info(args, ui: UI | None = None) -> int:
    ui = ui or UI()
    vault = Path(args.vault)
    data = read_key_file(vault / 'vault-key.json')
    kdf = data['kdf']
    objects = [p for p in (vault / 'objects').iterdir() if p.suffix == '.bin'] if (vault / 'objects').is_dir() else []
    ui.ok(f'{vault.as_posix()}: a Folder Vault, format {data["version"]}, made {data["created"]}')
    ui.info(f'Vault id   {data["vault_id"]}')
    ui.info(f'Wrapping   scrypt, N={kdf["n"]:,}, r={kdf["r"]}, p={kdf["p"]}: '
            f'{128 * kdf["n"] * kdf["r"] // 2 ** 20} MB of memory for each try of a passphrase')
    ui.info(f'Data key   {len(data["wrap"]["key"]) // 2} bytes wrapped with {data["wrap"]["cipher"]}: '
            'the 32-byte key and its 16-byte tag')
    ui.info(f'Objects    {len(objects)} locked files, {human_size(sum(p.stat().st_size for p in objects))}')
    log_path = vault / 'log.txt'
    if log_path.exists():
        ui.info('Log:')
        for line in log_path.read_text(encoding='utf-8').splitlines()[-args.lines:]:
            ui.detail(f'  {line}')
    return 0


def log(args, ui: UI | None = None) -> int:
    """Print the vault's log. Text is the default; --json gives one object with counts and no file names."""
    ui = ui or UI()
    vault = Path(args.vault)
    if not vault.is_dir():
        raise NotADirectoryError(f'{vault.as_posix()} is not a vault folder')
    path = vault / 'log.txt'
    lines = path.read_text(encoding='utf-8').splitlines() if path.exists() else []
    entries, counts = [], {}
    for line in lines:
        parts = line.split(None, 2)
        if len(parts) < 2:
            continue
        action = parts[1]
        entries.append({'time': parts[0], 'action': action, 'details': parts[2] if len(parts) > 2 else ''})
        counts[action] = counts.get(action, 0) + 1
    if getattr(args, 'json', False):
        payload = {'tool': TOOL, 'action': 'log', 'total': len(entries),
                   'counts': dict(sorted(counts.items())), 'entries': entries}
        print(json.dumps(payload, separators=(',', ':')))
        return 0
    if not entries:
        ui.warn(f'{path.as_posix()}: there is no log yet')
        return 0
    ui.ok(f'{path.as_posix()}: {len(entries)} entries')
    shown = entries[-max(int(getattr(args, 'lines', 10)), 1):]
    for entry in shown:
        ui.detail(f'  {entry["time"]}  {entry["action"]:<10}{entry["details"]}')
    ui.info('counts: ' + ', '.join(f'{name} {count}' for name, count in sorted(counts.items())))
    if len(shown) < len(entries):
        ui.info(f'showing the last {len(shown)}; add --lines N for more')
    return 0


# ------------------------------------------------------------------------------ demo
def run_demo(ui: UI | None = None) -> int:
    """Lock, restore and compare a synthetic tree in a temporary folder: never writes into the project."""
    ui = ui or UI()
    root = Path(tempfile.mkdtemp(prefix='folder-vault-demo-'))
    try:
        source = root / 'demo-docs'
        for rel, text in DEMO_FILES.items():
            target = source.joinpath(*rel.split('/'))
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(text.encode('utf-8'))
        files, _ = scan(source)
        ui.info(f'demo: {len(files)} synthetic files, working in a temporary folder')
        key_text = secrets.token_urlsafe(24)          # generated here, never printed
        bar = ui.progress('locking', len(files))
        try:
            locked = lock_folder(source, root / 'demo-vault', key_text, 2 ** 14, progress=bar.update)
        finally:
            bar.close()
        ui.ok(f'locked {locked.files} files ({human_size(locked.size)})')
        back = ui.progress('restoring', locked.files)
        try:
            restored = restore_vault(root / 'demo-vault', root / 'demo-restored', key_text, progress=back.update)
        finally:
            back.close()
        ui.ok(f'restored {len(restored.done)} files (SHA-256 verified)')
        result = compare_folders(source, root / 'demo-restored')
        outcome = {}
        for rel in result['same']:
            outcome[rel] = 'same'
        for rel in result['different']:
            outcome[rel] = 'changed'
        for rel in result['only_a']:
            outcome[rel] = 'missing'
        for rel in result['only_b']:
            outcome[rel] = 'extra'
        rows = []
        for rel in files:
            path = source.joinpath(*rel.split('/'))
            rows.append((rel, f'{path.stat().st_size:,}', sha256_hex(path.read_bytes())[:8],
                         outcome.get(rel, 'unknown')))
        ui.table(['FILE', 'BYTES', 'SHA-256', 'RESULT'], rows)
        bad = result['different'] + result['only_a'] + result['only_b']
        if bad:
            ui.error(f'demo failed: {len(bad)} files did not come back the same')
            ui.hint('the demo wrote only to a temporary folder; run again with --no-color and send the output')
            return 1
        ui.ok(f'demo passed: {len(result["same"])} files locked, restored and compared, 0 changed')
        return 0
    except Exception as err:                          # noqa: BLE001  (a demo reports, never tracebacks)
        ui.error(f'demo failed: {type(err).__name__}: {err}')
        ui.hint('nothing in the project was touched: the demo only used a temporary folder')
        return 1
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ------------------------------------------------------------------------------ interactive menu
def _passphrase_file(ui: UI) -> str | None:
    chosen = ui.ask('Passphrase file (blank: be asked here): ', '')
    return chosen or None


def menu_lock(ui: UI) -> None:
    default_source = 'data/company-docs' if Path('data/company-docs').is_dir() else ''
    source = ui.ask(f'Folder to lock{f" [{default_source}]" if default_source else ""}: ', default_source)
    if not source:
        raise ValueError('no folder was given')
    vault = ui.ask('New vault folder [my-vault]: ', 'my-vault')
    args = argparse.Namespace(folder=source, vault=vault, passphrase_file=_passphrase_file(ui))
    lock(args, ui)


def menu_restore(ui: UI) -> None:
    vault = ui.ask('Vault folder [my-vault]: ', 'my-vault')
    folder = ui.ask('Restore into [restored]: ', 'restored')
    force = ui.ask('Replace files already there? [y/N]: ', 'n').lower().startswith('y')
    args = argparse.Namespace(vault=vault, folder=folder, passphrase_file=_passphrase_file(ui), force=force)
    restore(args, ui)


def menu_compare(ui: UI) -> None:
    a = ui.ask('First folder [data/company-docs]: ', 'data/company-docs')
    b = ui.ask('Second folder [restored]: ', 'restored')
    compare(argparse.Namespace(a=a, b=b, json=False), ui)


def menu_backup(ui: UI) -> None:
    vault = ui.ask('Vault folder [my-vault]: ', 'my-vault')
    folder = ui.ask('Copy the key file into [backups]: ', 'backups')
    backup_key(argparse.Namespace(vault=vault, folder=folder, passphrase_file=_passphrase_file(ui)), ui)


def menu_rekey(ui: UI) -> None:
    vault = ui.ask('Vault folder [my-vault]: ', 'my-vault')
    old = ui.ask('Old passphrase file (blank: be asked here): ', '')
    new = ui.ask('New passphrase file (blank: be asked here): ', '')
    change(argparse.Namespace(vault=vault, passphrase_file=old or None, new_passphrase_file=new or None), ui)


def menu_log(ui: UI) -> None:
    vault = ui.ask('Vault folder [my-vault]: ', 'my-vault')
    log(argparse.Namespace(vault=vault, lines=10, json=False), ui)


def menu(ui: UI) -> int:
    """The no-subcommand menu, only ever reached in a real terminal."""
    ui.ok(f'Folder Vault {VERSION}: interactive menu')
    while True:
        ui.write('')
        ui.write('  1  lock        lock a folder into a new vault')
        ui.write('  2  restore     restore a vault into a folder')
        ui.write('  3  compare     compare two folders by SHA-256')
        ui.write('  4  backup-key  copy the key file, and test the copy')
        ui.write('  5  rekey       change the passphrase')
        ui.write('  6  log         show what was done, with counts')
        ui.write('  7  demo        try it on a synthetic tree in a temp folder')
        ui.write('  8  quit        leave without doing anything (default)')
        choice = ui.ask('Choose 1-8 [8]: ', '8').lower()
        if choice in ('8', 'q', 'quit', ''):
            ui.info('Nothing more was done.')
            return 0
        try:
            if choice == '1':
                menu_lock(ui)
            elif choice == '2':
                menu_restore(ui)
            elif choice == '3':
                menu_compare(ui)
            elif choice == '4':
                menu_backup(ui)
            elif choice == '5':
                menu_rekey(ui)
            elif choice == '6':
                menu_log(ui)
            elif choice == '7':
                run_demo(ui)
            else:
                ui.warn(f'{choice!r} is not on the menu: choose 1 to 8')
                continue
        except KeyboardInterrupt:
            ui.warn('Cancelled: back to the menu.')
        except SystemExit:
            raise
        except Exception as err:                      # noqa: BLE001  (the menu stays usable)
            report_error(err, 'run that step', ui, choice)
        ui.ask('Press Enter to return to the menu ', '')


# ------------------------------------------------------------------------------ errors
def report_error(err: BaseException, verb: str, ui: UI, command: str | None = None) -> int:
    """One friendly line and one hint: never a traceback, and never a passphrase or key."""
    if isinstance(err, KeyboardInterrupt):
        ui.warn('Cancelled: nothing more was done.')
        return 130
    if isinstance(err, WrongPassphrase):
        ui.error(f'Cannot open the vault: {str(err).rstrip(".")}.')
        ui.hint('Nothing was written. Check the passphrase and the key file, then try again.')
        return 1
    if isinstance(err, Damaged):
        ui.error(f'Cannot open the vault: {str(err).rstrip(".")}.')
        ui.hint('Nothing was written for that file. Try a key file backup, or an unchanged vault copy.')
        return 1
    if isinstance(err, UnsafePath):
        ui.error(f'Cannot lock: {str(err).rstrip(".")}.')
        ui.hint('Folder Vault could not restore it safely: rename it first.')
        return 1
    if isinstance(err, FileExistsError):
        ui.error(f'Not saved: {str(err).rstrip(".")}.')
        if command == 'restore':
            ui.hint('choose another folder, or add --force to replace the files already in it.')
        else:
            ui.hint('choose another folder or vault name: nothing was overwritten.')
        return 1
    if isinstance(err, NotADirectoryError):
        ui.error(f'Cannot {verb}: {str(err).rstrip(".")}.')
        ui.hint('give a folder that already exists, such as data/company-docs.')
        return 1
    if isinstance(err, FileNotFoundError):
        if err.filename:
            ui.error(f'Cannot {verb}: there is nothing at {Path(err.filename).as_posix()}.')
        else:
            ui.error(f'Cannot {verb}: {str(err).rstrip(".")}.')
        ui.hint('check the path; python vault.py --help shows the examples.')
        return 1
    if isinstance(err, OSError):
        where = Path(err.filename2 or err.filename or '.').as_posix()
        ui.error(f'Cannot {verb}: {(err.strerror or str(err)).rstrip(".")} ({where}).')
        ui.hint('close any program using that file, or choose another folder.')
        return 1
    if isinstance(err, ValueError):
        ui.error(f'Cannot {verb}: {str(err).rstrip(".")}.')
        message = str(err).lower()
        if 'terminal' in message or 'no passphrase given' in message:
            ui.hint('use -p FILE to read the passphrase from a file, or run the command in a terminal.')
        elif 'passphrase' in message:
            ui.hint('passphrases need at least 12 characters; -p FILE reads one from a file.')
        else:
            ui.hint('nothing was changed; python vault.py --help lists the commands.')
        return 1
    ui.error(f'Cannot {verb}: {type(err).__name__}: {err}')
    ui.hint('python vault.py --help lists the commands and examples.')
    return 1


# ------------------------------------------------------------------------------ the command line
def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument('--no-color', action='store_true', default=argparse.SUPPRESS,
                        help='turn colour off (also off when NO_COLOR is set, or stdout is not a terminal)')
    common.add_argument('--quiet', action='store_true', default=argparse.SUPPRESS,
                        help='keep results and errors, drop decorative lines')

    parser = argparse.ArgumentParser(prog='vault.py', description='Lock whole folders into a vault, and restore '
                                     'them exactly.', epilog=EXAMPLES,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--version', action='version', version=f'{TOOL} {VERSION}')
    parser.add_argument('--no-color', action='store_true', help='turn colour off')
    parser.add_argument('--quiet', action='store_true', help='keep results and errors, drop decorative lines')
    parser.add_argument('--json', action='store_true', default=argparse.SUPPRESS,
                        help='machine-readable output (compare and log)')
    parser.add_argument('--demo', action='store_true',
                        help='lock, restore and compare a synthetic tree in a temporary folder')
    commands = parser.add_subparsers(dest='command')

    specs = {'lock': ('lock a folder into a new vault', ['folder', 'vault']),
             'verify': ('open and check every file, writing nothing', ['vault']),
             'restore': ('restore every file into a folder', ['vault', 'folder']),
             'compare': ('compare two folders file by file', ['a', 'b']),
             'backup-key': ('copy the key file into a folder, and test the copy', ['vault', 'folder']),
             'rekey': ('change the passphrase', ['vault']),
             'info': ("show the key file's settings and the log", ['vault']),
             'log': ('show what was done, with counts and no file names', ['vault'])}
    for name, (about, places) in specs.items():
        cmd = commands.add_parser(name, help=about, description=about, parents=[common])
        for place in places:
            cmd.add_argument(place)
        if name not in ('compare', 'info', 'log'):
            cmd.add_argument('-p', '--passphrase-file', help='read the passphrase from the first line of this file')
        if name == 'rekey':
            cmd.add_argument('--new-passphrase-file', help='read the new passphrase from the first line of this file')
        if name == 'restore':
            cmd.add_argument('--force', action='store_true', help='replace files that are already in the folder')
        if name in ('info', 'log'):
            cmd.add_argument('--lines', type=int, default=10, help='how many lines of the log to show (default 10)')
        if name in ('compare', 'log'):
            cmd.add_argument('--json', action='store_true', default=argparse.SUPPRESS,
                             help='print one JSON object with counts')
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ui = UI(quiet=bool(getattr(args, 'quiet', False)),
            color=False if getattr(args, 'no_color', False) else None)
    if getattr(args, 'json', False):
        ui.color = False                     # JSON wins over decoration

    if args.command is None:
        if args.demo:
            return run_demo(ui)
        if interactive():
            return menu(ui)
        parser.print_help()
        return 0
    if args.demo:
        parser.error('--demo runs on its own, without a subcommand')
    if getattr(args, 'json', False) and args.command not in ('compare', 'log'):
        parser.error('--json is available for compare and log')
    verb = VERBS[args.command]
    run = {'lock': lock, 'verify': verify, 'restore': restore, 'compare': compare, 'backup-key': backup_key,
           'rekey': change, 'info': info, 'log': log}[args.command]
    try:
        return run(args, ui)
    except KeyboardInterrupt as err:
        return report_error(err, verb, ui, args.command)
    except Exception as err:                 # noqa: BLE001  (friendly errors, never a traceback)
        return report_error(err, verb, ui, args.command)


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.exit(main())
