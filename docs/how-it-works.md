# How docker-age works

This page explains what a decrypt pass does, how each plaintext file is written, and what the waiting container does between deploys. It is for readers who want to know why a pass fails or how it behaves next to other passes.

## Encrypted and plain files stay apart

Each secret lives in git as `<name>.enc`, and docker-age writes the plaintext to `<name>` beside it, so `apps/x/.env.enc` becomes `apps/x/.env`. The `.enc` file is opened read-only and never changed. The plain file is generated and belongs in `.gitignore`.

Your compose files keep reading `apps/x/.env` as usual. `git status` stays meaningful on the server, and `git pull` never conflicts with a decrypted secret. When you rotate a secret, `git pull` brings the new `.enc` file and the next pass writes the new plaintext. A plain file that git still tracks is overwritten all the same, and the checkout then shows it as changed. Remove such files from git with `git rm --cached`.

## A decrypt pass

A pass searches the folder you name, or `REPO_ROOT`, and handles each file it finds:

- It reads the first bytes of each `.enc` file. `-----BEGIN AGE ENCRYPTED FILE-----` marks the armored age format and `age-encryption.org/v1` the binary one. Anything else fails the pass, because a `.enc` file that holds no age payload means the encrypt step went wrong.
- It decrypts with every identity in the identity file, so a file encrypted to any one of them decrypts.
- It refuses two names before decrypting anything. A file named only `.enc` has no plain name. A file named `<x>.enc.enc` would write a file that looks encrypted again and fails the next pass.
- With `--ext`, it checks each plain file the filter matches. Encrypted text there fails the pass with `stray age ciphertext at a plaintext path`, naming the file. This catches a secret encrypted in place instead of saved as `<name>.enc`. When a regular `<name>.enc` file sits beside it, that file's own result decides instead. A successful decrypt replaces the stale text. A failed one fails the pass and leaves the stale text in place, except after a failed rename, as [Writing a plain file](#writing-a-plain-file) explains.

A pass that searches its folders ends with one summary line, `decryption complete` or `decryption failed`, carrying four counts. `decrypted` counts the files written and `failed` the files that failed. `skipped` counts the plain files `--ext` checked and left alone, and `walk_errors` the folders that could not be read. Any failure or unreadable folder makes the command exit 1, so the deploy stops. When it cannot reach a path you named or `REPO_ROOT`, it logs `target not accessible`, `cannot open repo root` or `repo root unreadable` and exits 1 with no summary line. `REPO_ROOT` must name a folder: a file there fails with `invalid target`, since a file is decrypted by naming it. The line names the path by its setting, `REPO_ROOT`, or by its place among the paths you named, such as `target 2`, and never prints the path itself, so a secret pasted there by mistake stays out of the log. A pass that finds nothing exits 0 and logs `no matching files found`.

Running a pass again gives the same result. Each pass reads the unchanged `.enc` files and writes the same plaintext.

## Writing a plain file

docker-age writes each plaintext to a new file in the same folder, with a random name of the form `.atomicfile-<digits>.tmp`, asking for mode 0600 and, where the filesystem allows it, dropping the access-control entries the folder passes on. When the final check cannot show that only the owner can reach the file, the write logs `filesafe: private file is not shown owner-only` and goes on. It flushes the file to disk. It then renames it over `<name>` and flushes the folder, so the new `<name>` survives a power loss. An app reading `<name>` sees the old contents or the new ones, never half a file.

When the folder cannot be flushed, the pass logs `write is not durable` and still counts the file as decrypted. A write that fails before the rename leaves `<name>` as it was. A rename that reports an error may still have taken effect, so `<name>` can hold the new contents. Either way the pass logs `write error` for the failed write, and it tries to remove the temporary file if it created one. A link, folder or other special file at `<name>` is never replaced, so the file fails.

File names of the form `.atomicfile-<digits>.tmp` are reserved for these files, and a pass never reads one as a source or a plain file. A stopped pass can leave one behind. At the end of each pass that searches a folder, docker-age removes those that are more than 10 minutes old anywhere under that folder. A temporary file it cannot remove is left as it is and counted in the line `orphan tmp files could not be removed`. Delete it by hand. Keep your own files out of that name pattern.

Several passes can run on the same checkout at once, as when two stacks deploy together. Each uses its own random temporary names. The cleanup leaves files younger than 10 minutes alone, so it does not touch a file another pass is writing.

## The waiting container

Without a command, the container starts, marks itself healthy and waits. It does no decrypting of its own. Each `docker exec age /age-decrypt decrypt ...` starts a separate process that does one pass and exits with its result.

The waiting process needs `IDENTITY_PATH` set but never reads the identity file. A bad key therefore fails each `decrypt` command loudly while the container stays up, ready for the next try. A container that exited on a bad key would restart in a loop and leave nothing for the deploy step to reach.

The healthcheck runs `/age-decrypt health` every 30 seconds, with a 5-second timeout, 3 retries and a 15-second start period. It reads `/dev/shm/docker-age.healthy`, which the waiting process writes when it starts and removes when it stops. The healthcheck says only whether that process is alive. A decrypt result never changes it. Docker's health status notifies nobody on its own.

## Stopping a pass

A stop signal, `SIGINT` or `SIGTERM`, that lands before a pass ends makes the command exit 1. In place of the summary line, the pass logs one warning, `decryption canceled before completing`, with the stop's `cause`, at the `warn` level, and no error for the step the stop cut short. The paths named after the stop are not read. A plain file is written completely or not at all. The last check for a stop comes just before the rename. A signal that arrives after that check can still let that one file be written before the command exits 1. For `decrypt -`, a stop during the write to standard output can leave the reader with part of the plaintext. A stop that lands after the pass's last check leaves its result as it was.
