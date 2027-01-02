# docker-age

> **This repository is archived.** The `age` command and a short script on the server do this job, so it needs no container of its own. [Decrypt with a script](https://github.com/cplieger/docker-age/blob/dev/docs/script.md) has the script and shows how to put it into your deploy step. Consider [SOPS](https://github.com/getsops/sops) if you also want to edit your encrypted files. The images can still be pulled, but they get no more updates.
>
> This page describes version 5, which exists only as test versions. `latest` is version 4.3.5, and [its own page](https://github.com/cplieger/docker-age/blob/main/README.md) fits it.

[![Image Size](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/cplieger/docker-age/badges/size.json)](https://github.com/cplieger/docker-age/pkgs/container/docker-age) [![Platforms](https://img.shields.io/badge/platforms-amd64%20%7C%20arm64-blue)](https://github.com/cplieger/docker-age/pkgs/container/docker-age) [![base: distroless static](https://img.shields.io/badge/base-distroless%2Fstatic-2496ED?logo=docker)](https://github.com/cplieger/docker-age/blob/main/Dockerfile) [![Mutation](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/cplieger/docker-age/badges/mutation.json)](https://github.com/cplieger/docker-age/issues?q=label%3Agremlins-tracker) [![SBOM](https://img.shields.io/badge/SBOM-SPDX-1D4ED8)](https://github.com/cplieger/docker-age/releases)

<!-- hub-overview BEGIN -->
docker-age makes [age](https://github.com/FiloSottile/age) decryption part of your Docker Compose deploy: one command decrypts every age-encrypted `.env` file in your git checkout, right before your stacks start, and fails the deploy when one will not decrypt. Your secrets stay encrypted in git. It does not encrypt files or start your stacks.

## What it does

docker-age lets you commit every secret encrypted and still start each stack with a plain `.env` file:

- Writes `apps/x/.env` next to each `apps/x/.env.enc` and never changes the encrypted file, so `git pull` stays clean.
- Writes each `.env` readable by its owner only, and replaces it whole, so a stack never reads a half-written file.
- Returns an error when a file will not decrypt or a `.env` still holds encrypted text, so your deploy can stop.
- Tries every key in your identity file, so files encrypted to an old key decrypt until you remove it.
- Also decrypts any other file named `<name>.enc`, or one file you pipe through it.

## Who it is for

docker-age is built for Docker Compose stacks deployed from a git checkout, with each secret committed as an age-encrypted file. You need the age command-line tool to encrypt your files and an identity file from `age-keygen` on each server. Your deploy step must run `docker exec` before your stacks start. To decrypt one file by hand, the `age` command is all you need. docker-age is for decrypting every file on every deploy, from a small distroless image with no shell.

Two other projects suit a different setup:

- Consider [SOPS](https://github.com/getsops/sops) if you want an editor for encrypted YAML, JSON, ENV and INI files. It can use keys from AWS KMS, GCP KMS, Azure Key Vault, age or PGP.
- Consider [git-crypt](https://github.com/AGWA/git-crypt) if you want files decrypted whenever the repository is checked out, with keys shared through GPG.

docker-age is free software under the Apache-2.0 license.
<!-- hub-overview END -->

## Quick start

The image is on GitHub Container Registry and on Docker Hub as `cplieger/docker-age`, for `amd64` and `arm64`. To pin a version, use a release tag such as `v4.3.1` or `v4` in place of `latest`. This is the [`compose.yaml`](compose.yaml) in this repository. The container stays running between deploys, and your deploy step runs one `docker exec` command against it to decrypt. [Configuration](docs/configuration.md#running-once) also shows how to run one pass in a container that then exits.

```yaml
services:
  age:
    image: ghcr.io/cplieger/docker-age:latest
    container_name: age
    # Before each "docker compose up", your deploy step runs
    # "docker exec age /age-decrypt decrypt --ext .env" to write the .env files.
    restart: unless-stopped  # stays up between deploys so the deploy step can reach it

    environment:
      IDENTITY_PATH: "/age/keys.txt"  # required, your age identity file

    volumes:
      # Put your age identity in keys.txt, then run "sudo chown 65532:65532 keys.txt"
      # and "sudo chmod 600 keys.txt" before the first decrypt.
      - "/path/to/age-keys:/age:ro"
      # Your checkout with the .env.enc files. For each folder that holds one, run
      # "sudo chgrp 65532 <folder>" and "sudo chmod g+w <folder>" before the first decrypt.
      - "/path/to/repo:/repo"
```

1. On your computer, encrypt each `.env` file to your age recipients with `age -a -R recipients.txt -o apps/myservice/.env.enc apps/myservice/.env`.
2. Keep the plain files out of git with `echo 'apps/*/.env' >> .gitignore`.
3. If git already tracks a plain `.env`, run `git rm --cached apps/myservice/.env`. Otherwise git would show your decrypted secret as a change you could commit.
4. Commit the `.env.enc` files and `.gitignore`.
5. On the server, put your age identity in `/path/to/age-keys/keys.txt`, then run `sudo chown 65532:65532 keys.txt` and `sudo chmod 600 keys.txt` in that folder.
6. For each folder in your checkout that holds a `.env.enc` file, run `sudo chgrp 65532 apps/myservice` and `sudo chmod g+w apps/myservice`. To run the container as the checkout's owner instead, see [Configuration](docs/configuration.md#running-as-another-user).
7. Run `docker compose up -d`.
8. Add `docker exec age /age-decrypt decrypt --ext .env` to your deploy step, before `docker compose up` runs. Make the deploy stop when that command fails.

Run that command once by hand. You should see `decryption complete` with a `decrypted=` count above 0. If you see `failed to load identities` with `permission denied`, the container's user cannot read `keys.txt`, so repeat step 5. With any other error in that line, fix `keys.txt` itself, which must hold one age identity per line and be 1 MB at most.

## Configuration reference

Settings are environment variables. Recreate the container after you change one.

| Variable | Description | Default |
| --- | --- | --- |
| `IDENTITY_PATH` | Path inside the container to your age identity file from `age-keygen`. Every identity in it is tried, one per line | required |
| `REPO_ROOT` | Folder that `decrypt --ext` searches when you name no path. A file there fails the pass | `/repo` |
| `LOG_LEVEL` | `debug`, `info`, `warn` or `error`. `debug` shows why each file was skipped | `info` |

| Mount | Description |
| --- | --- |
| `/age` | The folder that holds your identity file. Mount it read-only |
| `/repo` | Your checkout. Each `.env` is written next to its `.env.enc` here |

The image opens no ports. The container runs these commands through `docker exec age /age-decrypt <command>`:

| Command | What it does |
| --- | --- |
| `decrypt --ext .env` | Decrypts every `.env.enc` file under `REPO_ROOT` to the `.env` beside it |
| `decrypt <path>` | Decrypts that `.enc` file, or every `.enc` file in that folder |
| `decrypt -` | Decrypts one file from standard input to standard output |
| `health` | Runs the healthcheck |

`decrypt` with no path and no `--ext` is an error. When a pass finds no file to decrypt, it logs a warning and exits 0. A pass fails on an encrypted file over 10 MB or a decrypted file over 1 MB. [Configuration](docs/configuration.md) has every command, the `--ext` rules and a one-time `docker run` form.

## Security

The image opens no ports and runs as UID 65532 on a distroless base with no shell. Each decrypted file is written asking for mode 0600 and appears complete or not at all. A selected `.enc` file that is not age-encrypted fails the pass. So does a selected file such as `.env` that holds encrypted text while no regular `.env.enc` file sits beside it ([how `--ext` selects files](docs/configuration.md#how---ext-selects-files)). A link or other special file in place of a source fails it too. Lookups stay inside the folder you name, so a link cannot pull in an outside file.

Several passes can safely run on one checkout at once. A pass expects no other program to rename or replace files in the checkout while it runs. Give no untrusted program write access to it. Deleting a `.env.enc` file leaves its `.env` on disk, so delete that file yourself when you retire a secret. [Security](docs/hardening.md) has a hardened compose example and what the image contains.

## Troubleshooting

The healthcheck reports only that the waiting container is running and ready for `docker exec`. It stays healthy after a failed decrypt. The `docker exec` command reports a failure with a non-zero exit code instead, and that is what your deploy step must check. [Monitoring](docs/monitoring.md) lists the exit codes and where a pass writes its output.

- `repo root unreadable` after your deploy tool syncs the repository. The tool deleted the checkout folder and cloned it again, and the container still has the deleted folder mounted. Mount the parent folder at `/repo` and set `REPO_ROOT=/repo/<repo-name>`.
- `stray age ciphertext at a plaintext path`. A file you encrypted still has its plain name. Rename it to `<name>.enc`.
- `write error` with `create temp file: permission denied`. The container's user cannot write to that folder. Repeat step 6 of the quick start.
- `no matching files found under repo root`. Nothing matched, and the pass still exits 0, so your deploy step goes on. Check `REPO_ROOT`, the `/repo` mount and the `--ext` value.

## Documentation

- [Decrypt with a script](docs/script.md) does the same job without this container.
- [Configuration](docs/configuration.md) has the identity file format, every command, the `--ext` rules, running once and running as another user.
- [How docker-age works](docs/how-it-works.md) explains a decrypt pass, how files are written and the waiting container.
- [Security](docs/hardening.md) has what docker-age refuses, the hardened compose example and what the image contains.
- [Monitoring](docs/monitoring.md) says what each exit code means and how to be told a pass failed.

## Credits

docker-age decrypts with the [age](https://github.com/FiloSottile/age) Go library by [@FiloSottile](https://github.com/FiloSottile). All credit for the encryption goes to the age maintainers.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Disclaimer

This project is built with care and follows security best practices, but it is intended for personal / self-hosted use. No guarantees of fitness for production environments. Use at your own risk.

This project was built with AI assistance. The human maintainer defines architecture, supervises implementation, and makes all final decisions.

## License

Apache-2.0. See [LICENSE](LICENSE).

The image carries the license text of every bundled component under `/usr/share/licenses/`, including the BSD-3-Clause text of the [age](https://github.com/FiloSottile/age) library it links.
