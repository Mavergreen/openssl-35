# platform: host-agnostic
# spec: INGREDIENTS.md "etc/ssl/openssl.cnf" -- shipyard's stage_product.sh splices this file
#       into the generated postinstall, inside `( : ; <hook> ) || { ...; exit 1; }`, after
#       ROOT="${3%/}" is set: it is a fragment, not a script, and $ROOT is the target volume with no
#       trailing slash. The product's openssl.cnf ends by including this directory, and OpenSSL 3.5
#       leaves an ERR_LIB_SYS "calling stat" error on the thread's error queue when it is missing, so
#       every install leaves it present. It is the user's: an upgrade creates it if absent and never
#       touches what it holds.
d="$ROOT/usr/local/mavergreen/etc/openssl35/openssl.cnf.d"
if [ ! -d "$d" ]; then
  mkdir -p "$d" || { echo "openssl35: cannot create $d" >&2; exit 1; }
  chmod 755 "$d" || { echo "openssl35: cannot set mode 755 on $d" >&2; exit 1; }
fi
