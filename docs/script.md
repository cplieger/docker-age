# Decrypt with a script

[`decrypt-env.sh`](decrypt-env.sh) decrypts every `.env.enc` in your checkout to the `.env` beside it, as `docker exec age /age-decrypt decrypt --ext .env` does. It runs on the server itself, with the [age](https://github.com/FiloSottile/age) command, so no container has to stay up between two deploys.

I tested the script on Debian with age 1.4.0. Your encrypted files stay as they are.

## Set it up

1. Install age on the server, for example with `sudo apt install age` on Debian or Ubuntu. The [age page](https://github.com/FiloSottile/age#installation) lists other systems. If a line in your identity file starts with `AGE-SECRET-KEY-PQ-1`, you need age 1.3.0 or newer. `age --version` shows which one you have.
2. Save the script on the server and make it executable with `chmod +x decrypt-env.sh`.
3. Sign in as the user your deploy step runs as, and give that user the identity file, which belonged to the container's user until now:

   ```sh
   sudo chown "$(id -u)" /path/to/age-keys/keys.txt
   ```

4. Run the script once as that user. If it says `Permission denied` for a folder with a `.env.enc`, give that folder to the user too. For any other folder, such as the data of a database, leave the folder as it is and run the script with `sudo`.

   ```sh
   ./decrypt-env.sh /path/to/repo /path/to/age-keys/keys.txt
   ```

   The last line says how many files it decrypted, such as `level=info msg="decryption ended" decrypted=4 failed=0`. If age warns that a file "could be decrypted by a future quantum computer", that is about the type of your key, and the file is decrypted all the same.

5. In your deploy step, put this command in place of `docker exec age /age-decrypt decrypt --ext .env`, before `docker compose up`. Make the deploy stop when it fails.
6. Remove the container with `docker rm -f age`, and then its service from your `compose.yaml`.

Each `.env` then belongs to the user who runs the script, no longer to the container's user `65532`.

## What it does and does not do

- Only its owner can read a `.env`, and it is replaced whole. When a file does not decrypt, its old `.env` stays, the script goes on with the next one and ends with exit code 1.
- It tries every identity in the identity file, as docker-age does.
- A second run waits for the first one to end.
- It fails when it finds no `.env.enc`. docker-age only logged a warning.
- It decrypts files whose name ends in `.env.enc` alone. For other names, change `.env` in the script.
- It does not look for a `.env` that still holds encrypted text, which made docker-age fail.
- To decrypt one file by hand, run `age -d -i keys.txt file.enc`.

## If you want to edit encrypted files

[SOPS](https://github.com/getsops/sops) opens an encrypted `.env`, YAML or JSON file in your editor and encrypts it again when you save. It takes age keys too. It encrypts only the values, so git shows which setting changed. Its files have a format of their own. To move to it, decrypt your files with the script first, then encrypt each one with SOPS.
