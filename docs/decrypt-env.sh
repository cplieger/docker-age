#!/bin/sh
# Decrypts every .env.enc in a checkout to the .env beside it, with the age command,
# and every other file whose name ends in .env.enc, such as prod.env.enc.
#
#   decrypt-env.sh /path/to/repo /path/to/keys.txt
#
# When a file does not decrypt, its old .env stays and the exit code is 1, so your
# deploy step can stop.
umask 077
root=${1:?name the folder of your checkout}
keys=${2:?name your age identity file}

die() {
  printf 'level=error msg="%s"\n' "$1" >&2
  exit 1
}

command -v age >/dev/null || die "age is not installed"
[ -r "$keys" ] || die "the identity file cannot be read"

# One run at a time, so a run can remove what a killed one left behind.
exec 9<"$keys"
flock -w 300 9 || die "another run has not ended in 5 minutes"
find "$root" -name .git -prune -o -type f -name '*.env.new.??????' -exec rm -f {} +

new=''
trap '[ -z "$new" ] || rm -f "$new"' EXIT
trap 'exit 1' HUP INT TERM

list=$(find "$root" -name .git -prune -o ! -type d -name '*.env.enc' -print) || die "the checkout cannot be read"
[ -n "$list" ] || die "no .env.enc in the checkout"
good=0 bad=0
while IFS= read -r file; do
  # The new file replaces the old one in one step, so no stack reads half of it.
  if new=$(mktemp "${file%.enc}.new.XXXXXX") && age -d -i "$keys" -o "$new" "$file" && [ -s "$new" ] && mv -fT "$new" "${file%.enc}"; then
    good=$((good + 1))
  else
    bad=$((bad + 1))
    printf 'level=error msg="not decrypted" file="%s"\n' "$file" >&2
    [ -z "$new" ] || rm -f "$new"
  fi
  new=''
done <<LIST
$list
LIST
printf 'level=info msg="decryption ended" decrypted=%d failed=%d\n' "$good" "$bad"
[ "$bad" -eq 0 ]
