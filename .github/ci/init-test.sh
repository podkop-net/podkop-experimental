#!/bin/sh
# .github/ci/init-test.sh: the functions of /etc/init.d/podkop that give the DNS of the LAN back and
# that tell a backend what its stop is for, with procd, dnsmasq and the program made up. From the root
# of the repository, as root in a container thrown away afterwards: it writes /etc/config/dhcp,
# /etc/init.d/dnsmasq and /usr/bin/podkop there. The job kernel of tests.yml runs it in Alpine
# (kernel.sh), whose busybox reads a script as OpenWrt's does; uci is made up there too. In a container
# of OpenWrt the same script runs with OpenWrt's own uci and functions.sh:
#   docker run --rm -v "$PWD:/w:ro" -w /w IMAGE sh .github/ci/init-test.sh
# no "set -u": rc.common and functions.sh of OpenWrt do not run with it
[ -f /.dockerenv ] || { echo "only in a container: this overwrites the settings of dnsmasq"; exit 1; }
script=$PWD/podkop/files/etc/init.d/podkop
T=/tmp/init-test
# "cut-short": the test calls itself so for a restart whose shell ends in the midst of it
[ "$1" = cut-short ] || rm -rf "$T"
mkdir -p "$T/bin" /etc/config /etc/init.d /var/run/podkop /tmp/dnsmasq.cfg01411c.d /tmp/.uci
[ -p "$T/clock" ] || mkfifo "$T/clock"
# procd_lock of rc.common holds the lock of the service so until the script has ended
# shellcheck disable=SC3023 # busybox has descriptors above 9
exec 1000> "$T/lock"
bad=0
cases=0

# --- what the script finds on a router

# the program: runs, and gives back ("release"), as long as the files say so
cat > /usr/bin/podkop <<'I'
#!/bin/sh
echo "podkop $*" >> /tmp/init-test/calls
case $1 in
show_version) [ ! -e /tmp/init-test/broken ] ;;
release) [ ! -e /tmp/init-test/broken ] && [ ! -e /tmp/init-test/no-release ] ;;
esac
I
printf '#!/bin/sh\necho "dnsmasq $*" >> /tmp/init-test/calls\n' > /etc/init.d/dnsmasq
chmod 755 /usr/bin/podkop /etc/init.d/dnsmasq

if [ -x /sbin/uci ]; then
	echo "with the uci of $(sed -n "s/^DISTRIB_DESCRIPTION='\(.*\)'/\1/p" /etc/openwrt_release)"
	# shellcheck source=/dev/null
	. /lib/functions.sh
else
	echo "with a uci made up for the one section of dnsmasq"
	# the settings file, and the changes staged on it a line each: set|add_list|delete OPTION VALUE
	cat > "$T/bin/uci" <<'I'
#!/bin/sh
[ "$1" = -q ] && shift
file=/etc/config/dhcp staged=/tmp/.uci/dhcp S='dhcp.@dnsmasq[0].'
touch "$staged"
now() {
	awk -v want="$1" '
		function drop(name,  i) { for (i = 1; i <= n; i++) if (key[i] == name) key[i] = "" }
		function put(name, val, li) { n++; key[n] = name; value[n] = val; list[n] = li }
		FNR == NR { if ($1 == "option" || $1 == "list") { v = $0; sub(/^[^\047]*\047/, "", v); sub(/\047$/, "", v); put($2, v, $1 == "list") } next }
		{ v = $0; sub(/^[^ ]+ [^ ]+ ?/, "", v); if ($1 != "add_list") drop($2); if ($1 != "delete") put($2, v, $1 == "add_list") }
		END {
			if (want == "") { print "package dhcp\n\nconfig dnsmasq"
				for (i = 1; i <= n; i++) if (key[i] != "") print "\t" (list[i] ? "list " : "option ") key[i] " \047" value[i] "\047"; exit }
			for (i = 1; i <= n; i++) if (key[i] == want) { printf "%s%s", found ? " " : "", value[i]; found = 1 }
			if (found) print ""; exit !found
		}' "$file" "$staged"
}
path=${2-}
case $1 in
get) case $path in "$S"*) now "${path#"$S"}" ;; *) exit 1 ;; esac ;;
export) now "" ;;
set | add_list) rest=${path#"$S"}; echo "$1 ${rest%%=*} ${rest#*=}" >> "$staged" ;;
delete) now "${path#"$S"}" > /dev/null || exit 1; echo "delete ${path#"$S"}" >> "$staged" ;;
revert) [ "$path" = dhcp ] && { : > "$staged"; exit 0; }
	awk -v name="${path#"$S"}" '$2 != name' "$staged" > "$staged.new"; mv "$staged.new" "$staged" ;;
*) echo "uci $*: not made up" >&2; exit 1 ;;
esac
I
	chmod 755 "$T/bin/uci"
	PATH=$T/bin:$PATH
	config_load() { :; }
	config_get() {
		# shellcheck disable=SC2034 # eval reads it
		config_value=$(sed -n "s/^[[:space:]]*option $3 '\(.*\)'\$/\1/p" /etc/config/podkop)
		eval "$1=\$config_value"
	}
	config_get_bool() {
		config_get "$1" "$2" "$3"
		eval "case \$$1 in 1 | on | true | yes | enabled) $1=1 ;; 0 | off | false | no | disabled) $1=0 ;; *) $1=\$4 ;; esac"
	}
fi
logger() { echo "log $*" >> "$T/calls"; }
nft() { echo "nft $*" >> "$T/calls"; }
sync() { :; }
procd_open_instance() { :; }
procd_close_instance() { echo "procd close" >> "$T/calls"; }
procd_set_param() { echo "procd $*" >> "$T/calls"; }
# what procd says of the service: what the test wrote
ubus() { cat "$T/procd" 2> /dev/null; }
# the seconds of the one that waits: each lasts until the test lets it pass
# shellcheck disable=SC3023 # busybox has descriptors above 9
exec 1001<> "$T/clock"
sleep() {
	read -r who _ < /proc/self/stat
	echo "$who $1" >> "$T/slept"
	# shellcheck disable=SC3023
	read -r _ <&1001
}

# shellcheck source=/dev/null
. "$script"

# --- the cases

plain="config dnsmasq
	option cachesize '1000'
	list server '8.8.8.8'
	list server '/lan/192.168.1.1'"
taken="config dnsmasq
	option cachesize '0'
	option noresolv '1'
	option dnsforwardmax '1000'
	option podkop_taken '1'
	option podkop_cachesize '1000'
	list podkop_server '8.8.8.8'
	list server '/lan/192.168.1.1'
	list server '127.0.0.42'"
# procd's words for a backend it keeps, and for one it has been told to stop
kept='{"podkop":{"instances":{"main":{"running":true,"pid":1,"respawn":{"threshold":600,"timeout":1,"retry":0}}}}}'
stopping='{"podkop":{"instances":{"main":{"running":true,"pid":1}}}}'
retry=/tmp/dnsmasq.cfg01411c.d/podkop-retry.conf
away=/tmp/dnsmasq.cfg01411c.d/podkop-away.conf

stage() { # what the backend stages at its take-over
	uci add_list "dhcp.@dnsmasq[0].server=127.0.0.42"
	uci add_list "dhcp.@dnsmasq[0].podkop_server=8.8.8.8"
	uci delete "dhcp.@dnsmasq[0].server"
	uci add_list "dhcp.@dnsmasq[0].server=/lan/192.168.1.1"
	uci add_list "dhcp.@dnsmasq[0].server=127.0.0.42"
	uci set "dhcp.@dnsmasq[0].noresolv=1"
	uci set "dhcp.@dnsmasq[0].podkop_cachesize=1000"
	uci set "dhcp.@dnsmasq[0].cachesize=0"
	uci set "dhcp.@dnsmasq[0].podkop_taken=1"
	echo fast-dns-retry=100,3000 > "$retry"
}
router() { # NAME plain|staged|committed: a router with dnsmasq so, for the next case
	name=$1
	cases=$((cases + 1))
	rm -rf /tmp/.uci /var/run/podkop "$T/broken" "$T/no-release"
	mkdir -p /tmp/.uci /var/run/podkop
	rm -f /tmp/dnsmasq.cfg01411c.d/*
	: > "$T/calls"
	: > "$T/slept"
	: > "$T/procd"
	# the seconds the case before left over
	# shellcheck disable=SC3023,SC3045 # and read -t
	while read -t 0 _ <&1001 && read -r _ <&1001; do :; done
	echo "config settings 'settings'" > /etc/config/podkop
	unset CONFIG_settings_dont_touch_dhcp # of the case before: config_load of OpenWrt forgets nothing
	if [ "$2" = committed ]; then echo "$taken"; else echo "$plain"; fi > /etc/config/dhcp
	[ "$2" != staged ] || stage
}
fail() {
	echo "FAIL $name: $1"
	sed 's/^/     /' "$T/calls"
	bad=$((bad + 1))
}
is() { [ "$2" = "$3" ] || fail "$1: \"$2\", not \"$3\""; }  # WHAT GOT WANT
server() { uci -q get "dhcp.@dnsmasq[0].server"; }
called() { grep -c "$1" "$T/calls"; }
ours() { is "dnsmasq asks podkop" "$(server)" "/lan/192.168.1.1 127.0.0.42"; }
given_back() { # by the script, dnsmasq started once with what the user had
	is "the servers" "$(server | tr ' ' '\n' | sort | tr '\n' ' ')" "/lan/192.168.1.1 8.8.8.8 "
	is "the cache" "$(uci -q get "dhcp.@dnsmasq[0].cachesize")" 1000
	is "what was kept" "$(uci -q export dhcp | grep -c podkop)" 0
	[ ! -e "$retry" ] || fail "the line of the repeat is still there"
	is "starts of dnsmasq" "$(called '^dnsmasq restart')" 1
}
backend_socket() { # that of the backend for commands: any socket will do. OpenWrt has ubusd, Alpine syslogd
	if [ -x /sbin/ubusd ]; then
		/sbin/ubusd -s "$T/socket" &
		listens=$!
	else
		syslogd && ln -s /dev/log "$T/socket"
		listens=
	fi
	i=0
	until [ -S "$T/socket" ] || [ $i -ge 10 ]; do
		i=$((i + 1))
		command sleep 1
	done
	ln -s "$T/socket" /var/run/podkop/ctl.sock
	[ -S /var/run/podkop/ctl.sock ] || fail "no socket for the test"
}
# shellcheck disable=SC2034 # the script reads it
stops() { action=$1 && stop_service; }
waits() { # the one behind the file, its word, and that it runs
	read -r word waiting 2> /dev/null < "$STOP_REASON" || { fail "nothing tells what the stop is for"; waiting=; return; }
	is "what the stop is for" "$word" "$1"
	kill -0 "$waiting" 2> /dev/null || fail "nobody waits behind the file"
	seconds 1
	[ ! -e "/proc/$waiting/fd/1000" ] || fail "the one that waits holds the lock of the service: a stop would wait for it"
}
seconds() { # until the one that waits is in its Nth
	i=0
	until [ "$(grep -c "^$waiting 1\$" "$T/slept")" -ge "$1" ]; do
		[ $i -lt 10 ] || { fail "it does not wait for a second number $1"; return; }
		i=$((i + 1))
		command sleep 1
	done
}
second() { # one goes by for the one that waits
	# shellcheck disable=SC3023
	echo >&1001
}
passes() { # N [ALL]: N seconds go by, and the one that waits ends, ALL seconds after its start
	[ -n "$waiting" ] || return # told by waits
	i=0
	while [ $i -lt "$1" ]; do
		second
		i=$((i + 1))
	done
	# one of another shell is not waited for by "wait", and nobody buries it here
	i=0
	while grep -q '^State:[[:space:]]*[^Z[:space:]]' "/proc/$waiting/status" 2> /dev/null; do
		[ $i -lt 10 ] || { fail "it waits longer than $1 s"; kill -9 "$waiting"; break; }
		i=$((i + 1))
		command sleep 1
	done
	is "how long it waits" "$(grep -c "^$waiting 1\$" "$T/slept")" "${2-$1}"
}

if [ "$1" = cut-short ]; then
	stops restart
	exit
fi

router "a restart whose backend does not come" staged
stops restart
ours
waits restart
is "calls" "$(cat "$T/calls")" ""
passes 15
given_back
[ ! -e "$STOP_REASON" ] || fail "the file is still there"
is "the log" "$(called "log -t podkop podkop is not back 15 s after the restart: dnsmasq asks the router's servers again")" 1
is "the table of the firewall is a new backend's" "$(called ^nft)" 0

router "a backend that comes up while the DNS is given back" staged
backend_socket
stops restart
waits restart
passes 15
given_back
[ -z "$listens" ] || kill "$listens"
is "the backend is asked to look, after the DNS is given back" "$(grep -E '^(podkop|dnsmasq) ' "$T/calls" | tr '\n' ' ')" "dnsmasq restart podkop check_dataplane "

router "a restart whose backend does not come, the take-over committed" committed
stops restart
waits restart
passes 15
given_back
is "the file" "$(grep -c 127.0.0.42 /etc/config/dhcp)" 0

router "a restart" staged
stops restart
waits restart
rm "$STOP_REASON" # the backend has the DNS
passes 1
ours
is "calls" "$(cat "$T/calls")" ""

router "a restart soon after another" staged
stops restart
waits restart
first=$waiting
rm "$STOP_REASON"
stops restart
waits restart
second=$waiting
# the first one's time is up: the second's file is not its own
kill -9 "$second" 2> /dev/null
wait "$second" 2> /dev/null
waiting=$first
passes 1
ours
waiting=$second
is "whose file it is" "$(cat "$STOP_REASON")" "restart $second"

router "a program that does not know the file runs" staged
stops restart
waits restart
echo "running $$ 1700000000" > /var/run/podkop/state
echo "$kept" > "$T/procd"
passes 15
ours
[ ! -e "$STOP_REASON" ] || fail "the file is still there"

router "the state is of a backend that is gone" staged
stops restart
waits restart
echo "running 999999 1700000000" > /var/run/podkop/state
echo "$kept" > "$T/procd"
passes 15
given_back

router "a backend that does not end" staged
stops restart
waits restart
echo "running $$ 1700000000" > /var/run/podkop/state
echo "$stopping" > "$T/procd"
passes 15
given_back

router "a restart cut short between the stop and the start" staged
sh "$0" cut-short > /dev/null
waits restart
passes 1
given_back
is "the log" "$(called "log -t podkop a restart was cut short: dnsmasq asks the router's servers again")" 1

router "a restart cut short while the backend ends" staged
echo "$stopping" > "$T/procd"
sh "$0" cut-short > /dev/null
waits restart
second
seconds 2
ours
: > "$T/procd"
passes 1 2
given_back

router "a restart cut short before its stop" staged
echo "running $$ 1700000000" > /var/run/podkop/state
echo "$kept" > "$T/procd"
sh "$0" cut-short > /dev/null
waits restart
passes 15
ours
[ ! -e "$STOP_REASON" ] || fail "the file is still there"

router "a restart of a podkop that was stopped" plain
echo "restart 1" > "$STOP_REASON"
stops restart
[ ! -e "$STOP_REASON" ] || fail "there is a file"
is "one that waits" "$(cat "$T/slept")" ""

for value in 1 on; do
	router "a restart with Dont Touch My DHCP ($value)" committed
	printf "\toption dont_touch_dhcp '%s'\n" "$value" >> /etc/config/podkop
	stops restart
	[ ! -e "$STOP_REASON" ] || fail "there is a file"
	is "one that waits" "$(cat "$T/slept")" ""
done

router "the stop of an update by opkg" staged
# shellcheck disable=SC2034 # the script reads it
PKG_UPGRADE=1
stops stop
waits update
ours # the backend gives it back, with the short life of the answers
uci revert dhcp
echo max-ttl=10 > "$away"
passes 15
[ ! -e "$away" ] || fail "the line of the short life is still there"
[ ! -e "$STOP_REASON" ] || fail "the file is still there"
is "calls" "$(cat "$T/calls")" ""

router "the start after it" staged
stops stop
waits update
echo max-ttl=10 > "$away"
start_service || fail "it is not started"
[ ! -e "$away" ] || fail "the line of the short life is still there"
[ -e "$retry" ] || fail "the line of the repeat is gone"
passes 15
ours

router "a restart by the script of an update (apk)" staged
stops restart
waits restart
rm "$STOP_REASON"
passes 1
ours

router "an update with Dont Touch My DHCP" committed
printf "\toption dont_touch_dhcp '1'\n" >> /etc/config/podkop
stops stop
[ ! -e "$STOP_REASON" ] || fail "there is a file"
unset PKG_UPGRADE

for word in stop shutdown; do
	router "action $word" staged
	echo "restart 1" > "$STOP_REASON"
	stops "$word"
	[ ! -e "$STOP_REASON" ] || fail "there is a file"
	ours # the backend gives it back
done

router "a file that cannot be written" staged
rm -rf /var/run/podkop
said=$(stops restart 2>&1)
is "what it says" "$said" ""
[ ! -e "$STOP_REASON" ] || fail "there is a file"
mkdir -p /var/run/podkop

router "the program does not run at a start" staged
touch "$T/broken"
echo "restart 1" > "$STOP_REASON"
start_service && fail "it is started"
given_back
[ ! -e "$STOP_REASON" ] || fail "the file is still there"
is "the table of the firewall goes" "$(called '^nft delete table inet PodkopTable')" 1
is "an instance" "$(called '^procd')" 0

router "a start" staged
start_service || fail "it is not started"
is "the pause of procd" "$(sed -n 's/^procd respawn //p' "$T/calls")" "600 1 0"
is "an instance" "$(called '^procd close')" 1
ours

router "after a stop: the program gives back" staged
service_stopped
is "calls" "$(cat "$T/calls")" "podkop release"

router "after a stop: a backend still runs" staged
touch "$T/no-release"
service_stopped
ours

router "after a stop: the program does not run" staged
touch "$T/broken"
service_stopped
given_back
is "the table of the firewall goes" "$(called '^nft delete table inet PodkopTable')" 1

rm -rf "$T"
echo "$cases cases, $bad failures"
[ "$bad" = 0 ]
