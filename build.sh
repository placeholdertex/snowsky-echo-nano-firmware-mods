#!/usr/bin/env bash
# Build a custom firmware image and a matching recovery image.
#
#   ./build.sh [-f STOCK.IMG] [-d YYYYMMDD] [-o OUTDIR]
#
#   -f  stock firmware image (default: $FW_FILE from ./FIRMWARE, in this folder)
#   -d  build date written into the image (default: today)
#   -o  output folder (default: out)
#
# Applies every patches/*.patch in name order and writes
#   OUTDIR/<FW_FILE>            custom firmware, dated DATE
#   OUTDIR/recovery/<FW_FILE>   unmodified stock code, dated DATE + 1 day
#
# The device boots the installed firmware with the NEWEST date, so each image
# you flash must be dated later than the one already on the device. Several
# builds on one day need an explicit, increasing -d.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=FIRMWARE
. "$here/FIRMWARE"
tool=(python3 -I "$here/tools/echonano_fw.py")

fw="$here/$FW_FILE"
date=$(date +%Y%m%d)
out="$here/out"
while getopts "f:d:o:h" opt; do
    case $opt in
        f) fw=$OPTARG ;;
        d) date=$OPTARG ;;
        o) out=$OPTARG ;;
        *) sed -n '2,18s/^# \{0,1\}//p' "$0"; exit 1 ;;
    esac
done

[[ -f $fw ]] || { echo "stock image not found: $fw (copy $FW_FILE here or pass -f)" >&2; exit 1; }
[[ $date =~ ^[0-9]{8}$ ]] || { echo "date must be YYYYMMDD: $date" >&2; exit 1; }

# The patches only fit one exact stock build; check the date too.
read -r sum stock_date next_date < <(python3 -I - "$fw" "$date" <<'EOF'
import datetime, hashlib, struct, sys
d = open(sys.argv[1], "rb").read()
y, md = struct.unpack_from("<HH", d, 0)
nxt = datetime.datetime.strptime(sys.argv[2], "%Y%m%d") + datetime.timedelta(days=1)
print(hashlib.sha256(d).hexdigest(), f"{y:04x}{md:04x}", nxt.strftime("%Y%m%d"))
EOF
)
if [[ $sum != "$FW_SHA256" ]]; then
    echo "$fw is not the stock $FW_VERSION image this branch is written for" >&2
    echo "  expected sha256 $FW_SHA256" >&2
    echo "  got             $sum" >&2
    exit 1
fi
if [[ $date -le $stock_date ]]; then
    echo "build date $date must be later than the stock date $stock_date" >&2
    exit 1
fi

shopt -s nullglob
patches=("$here"/patches/*.patch)
(( ${#patches[@]} )) || { echo "no patches/*.patch found" >&2; exit 1; }

mkdir -p "$out/recovery"
echo "== $FW_VERSION custom firmware, date $date"
printf '   %s\n' "${patches[@]##*/}"
"${tool[@]}" patch "$fw" "$out/$FW_FILE" --date "$date" "${patches[@]}" | tail -1
echo "== recovery (stock code), date $next_date"
"${tool[@]}" patch "$fw" "$out/recovery/$FW_FILE" --date "$next_date" | tail -1
cat <<EOF

Install: copy $out/$FW_FILE to the root of the player's internal storage,
eject and restart. Only an image dated after the installed one boots.
Undo:    flash $out/recovery/$FW_FILE the same way.
EOF
