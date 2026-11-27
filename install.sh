#!/usr/bin/env bash
# install.sh — osintforge for Kali (works on Debian/Ubuntu too)
#   ./install.sh              install to ~/.local/bin + zsh/bash completion
#   ./install.sh --system     install to /usr/local/bin (needs sudo)
set -u
SRC="$(cd "$(dirname "$0")" && pwd)"
BIN="$HOME/.local/bin"
[[ "${1:-}" == "--system" ]] && BIN="/usr/local/bin"
mkdir -p "$BIN"

python3 -c "import sys; assert sys.version_info >= (3, 8), 'python 3.8+ required'"

# a wrapper keeps the tool runnable from anywhere
cat > "$BIN/osintforge" <<EOF
#!/usr/bin/env bash
exec python3 "$SRC/osintforge.py" "\$@"
EOF
chmod +x "$BIN/osintforge"

# module short-cuts: osint-dns, osint-web, ...
for m in dnsrecon whois ipinfo subdomains webscan takeover wayback dorks \
         email usernames social people phone metadata darkweb leaks crypto \
         company githubrecon scan; do
  cat > "$BIN/osint-$m" <<EOF
#!/usr/bin/env bash
exec python3 "$SRC/modules/${m//email/emailosint}.py" "\$@"
EOF
  chmod +x "$BIN/osint-$m"
done

echo "installed: osintforge + 20 module shortcuts -> $BIN"
[[ ":$PATH:" != *":$BIN:"* ]] && echo "NOTE: add $BIN to PATH (export PATH=\"$BIN:\$PATH\")"
python3 "$SRC/tests/run_tests.py" && echo "offline tests: green"
