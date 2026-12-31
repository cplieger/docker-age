# Decrypt with a script

[`decrypt-env.sh`](decrypt-env.sh) decrypts every `.env.enc` in your checkout to the `.env` beside it, as `docker exec age /age-decrypt decrypt --ext .env` does. It runs on the server itself, with the [age](https://github.com/FiloSottile/age) command, so no container has to stay up between two deploys.

I tested the script on Debian with age 1.4.0. Your encrypted files and your identity file stay as they are.

## Set it up

1. Install age on the server, for example with `sudo apt install age` on Debian or Ubuntu. The [age page](https://github.com/FiloSottile/age#installation) lists other systems.
2. Save the script on the server and make it executable with `chmod +x decrypt-env.sh`.
3. Run it once as the user your deploy step runs as. That user must be able to read the identity file and to write into each folder that holds a `.env.enc`:

   ```sh
   ./decrypt-env.sh /path/to/repo /path/to/age-keys/keys.txt
   ```

   The last line says how many files it decrypted, such as `level=info msg="decryption ended" decrypted=4 failed=0`.

4. In your deploy step, put this command in place of `docker exec age /age-decrypt decrypt --ext .env`, before `docker compose up`. Make the deploy stop when it fails.
5. Remove the `age` service with `docker compose down`, and then its `compose.yaml`.

A `.env` that docker-age wrote belongs to its user, `65532`. The script replaces it with one of your own.

## What it does and does not do

- Each `.env` can be read by its owner only and is replaced whole. When a file does not decrypt, its old `.env` stays, the script goes on with the next one and ends with exit code 1.
- It tries every identity in the identity file, as docker-age does.
- It fails when it finds no `.env.enc`. docker-age only logged a warning.
- It decrypts files named `.env.enc` alone. For another name, change `.env.enc` in the script.
- It does not look for a plain `.env` that holds encrypted text, and it does not limit the size of a file.
- To decrypt one file by hand, run `age -d -i keys.txt file.enc`.

## If you want to edit encrypted files

[SOPS](https://github.com/getsops/sops) opens an encrypted `.env`, YAML or JSON file in your editor and encrypts it again when you save. It works with the same age keys. Only the values are encrypted, so a change shows in git line by line. Its files are not age files, so you encrypt yours once more to move to it.
