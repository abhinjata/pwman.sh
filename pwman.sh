!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

DB="$HOME/.pwman.db"
CIPHER="aes-256-cbc"
ITER=20000 #PBKDF2 iterations

ask_master() {
  read -rsp "Master password: " MASTER
  echo
}

encrypt_pw() {
  local plaintext="$1"
  local master="$2"

  printf "%s" "$plaintext" \
    | openssl enc -$CIPHER -salt -pbkdf2 -iter $ITER -pass pass:"$master" \
    | base64
}

decrypt_pw() {
  local ciphertext="$1"
  local master="$2"

  printf "%s" "$ciphertext" \
    | base64 -d \
    | openssl enc -d -$CIPHER -salt -pbkdf2 -iter $ITER -pass pass:"$master"
}

gen_pw() {
  openssl rand -base64 24 |tr -dc 'A-Za-z0-9@#%^&*+='| head -c 16
  echo
}

init_db() {
  if [ -f "$DB" ]; then
    echo "Database already exists at $DB"
    exit 0
  fi

  sqlite3 "$DB" <<EOF
CREATE TABLE entries(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  password_enc TEXT NOT NULL
);
EOF

  echo "Initialized database at $DB"
}

add_entry() {
  local name="$1"

  echo "Enter password (leave empty to auto-generate):"
  read -rs pw
  echo

  if [-z "$pw" ]; then
    pw="$(gen_pw)"
    echo "Generated password: $pw"
  fi

  ask_master
  enc="$(encrypt_pw "$pw" "$MASTER")"

  sqlite3 "$DB" <<EOF
INSERT INTO entries(name, password_enc)
VALUES ('$name', '$enc');
EOF

  echo "Entry added."
}

get_entry() {
  local id="$1"

  row=$(sqlite3 "$DB" "SELECT password_enc FROM entries WHERE id=$id;")
  if [ -z "$row" ]; then
    echo "Entry not found!"
    exit 1
  fi

  ask_master
  pw="$(decrypt_pw "$row" "$MASTER" 2>/dev/null || true)"

  if [ -z "$pw" ]; then
    echo "Wrong master password!"
    exit 1
  fi

  echo "Password: $pw"
}

list_entries() {
  sqlite3 "$DB" "SELECT id, name FROM entries ORDER BY id;"
}

delete_entry() {
  local id="$1"
  sqlite3 "$DB" "DELETE FROM entries WHERE id=$id;"
  echo "Deleted entry $id."
}

case "${1:-}" in
  init)  init_db ;;
  add)    add_entry "$2" ;;
  get)   get_entry "$2" ;;
  list)   list_entries ;;
  delete) delete_entry "$2" ;;
  gen)    gen_pw ;;
  help|"" )
    cat <<EOF
Password Manager

Commands:
  init               Initialize database
  add <name>         Add password entry
  get <id>           Get/decrypt password
  list               List entries
  delete <id>        Delete entry
  gen                Generate random password
  help               Show this help

EOF
    ;;
  *)
    echo "Unknown command. Use: ./pwman.sh help"
    ;;
esac
