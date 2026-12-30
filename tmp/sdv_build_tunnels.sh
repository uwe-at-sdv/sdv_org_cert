#!/bin/bash

# --- The SDV tunnel authority presents ---
# The script's main functionality must be able to run without parameters.
# There might be additional parameters in the future for debugging or
# administrative tasks.

# Versions
# - 1.1.0 [2025-01-13]	--close, --show
# - 1.0.0 [2024-01-11] 	Tunneling works.
version=1.1.0

source _bashrc_colors


if [[ -n "${SDV_SSH_USER}" ]]; then
	SSH_USER="${SDV_SSH_USER}"
else
	SSH_USER="${USER}"
fi
# or simply SSH_USER="${SDV_SSH_USER:-${USER}}"

SSH_HOST=neoguul

function usage() {
	echo -e "------------------ ${bold}The SDV Tunnel Authority${reset} --------------------"
	echo -e "${note} Usage:"
	echo -e ""
	echo -e "* Knock and build tunnels"
	echo -e "$(basename $0)"
	echo -e ""
	echo -e "* Close tunnels"
	echo -e "$(basename $0) ${bold}[-c/--close]${reset}"
	echo -e ""
	echo -e "* Show tunnels"
	echo -e "$(basename $0) ${bold}[-s/--show]${reset}"
	echo -e "----------------------------------------------------------------"
	}

# What is the script supposed to do?
# Default is "build"
action="build"
while [[ "$1" == -* ]]; do
	case "$1" in
		-c|--close)		action="close"; shift ;;
		-s|--show)		action="show"; shift ;;
                -h|--help)		usage;
					exit 1 ;;
# End of options
		--)			shift ; break ;;
		*)			usage;
					echo -e "${error} Unknown action: $1. Try '[-c/--close]' or leave out";
					exit 1 ;;
	esac
done

function close_tunnel() {
	local LOCAL_PORT="$1"
	local REMOTE_HOST="$2"
	local REMOTE_PORT="$3"
	local SERVICE="$4"

	echo -e "----------------------------------------------------------------"
# Destroy existing tunnel. Looking for TCP at localhost:port AND procname contains ssh.
	local PID=$(lsof -t -i "TCP@localhost:${LOCAL_PORT}" -a -c ssh)
	if [ ! -z "${PID}" ]; then
		echo -e "${note} Terminating tunnel for ${bold}${service}${reset}, local port ${LOCAL_PORT}, pid ${PID}..."
# Kill soft. On fail kill hard. On success render message.
		(kill "${PID}" || kill -9 "${PID}") && echo -e "${ok} ...done. Process ${PID} terminated."
	else
		echo -e "${note} No process found on port ${LOCAL_PORT}."
	fi
	}

function rebuild_tunnel() {
	local LOCAL_PORT="$1"
	local REMOTE_HOST="$2"
	local REMOTE_PORT="$3"
	local SERVICE="$4"

	echo -e "----------------------------------------------------------------"
# Destroy existing tunnel
	local PID=$(lsof -t -i "TCP@localhost:${LOCAL_PORT}" -a -c ssh)
	if [ ! -z "${PID}" ]; then
		echo -e "${note} Terminating tunnel for ${bold}${service}${reset}, local port ${LOCAL_PORT}, pid ${PID}..."
# Kill soft. On fail kill hard. On success render message.
		(kill "${PID}" || kill -9 "${PID}") && echo -e "${ok} ...done. Process ${PID} terminated."
	fi
# Build new tunnel. -N means: do not request any remote command execution.
# This is important as soon as we truncate shell access for untrusted clients.
# Access to services via the tunnels will remain allowed, shell will be disabled.
	echo -e "Building tunnel for ${bold}${service}${reset}, ${LOCAL_PORT} -> ${REMOTE_PORT}..."
	if ! ssh -f -N -L "${LOCAL_PORT}":"${REMOTE_HOST}":"${REMOTE_PORT}" -C "${SSH_USER}"@"${SSH_HOST}" -o ControlMaster=no -o ControlPath=none 'sleep 86400'; then
		echo -e "${error} ...failed!"
	else
		echo -e "${ok} ...done."
	fi
	}

declare -a tunnels
# As a little hack we append a service name.
tunnels=(
	"1234:guul_bugtrax:443:bugtrax"
	"51937:guul_licgen:443:licgen"
	"51103:guul_en16931_saplite:51103:saplite"
	"56931:guul_en16931_validation:56931:validation"
	"52369:guul_metronom_wormhole_recoll:80:recoll"
	"14119:gwar:5000:nas"
	"53316:localhost:13316:tde4_pydoc_neoguul"
	"57920:neoguul_gitea:7920:gitea_http"
	"57922:neoguul_gitea:7922:gitea_ssh"
	)
# Per-user stuff
if [ "${SSH_USER}" == "uwe" ]; then
	tunnels+=(
		"53306:guul_lamp_qm2:53307:qm2"
		"53690:guul_lamp_subversion:3690:subversion"
		"57993:guul_towbenshlag_dovecot:993:dovecot"
		"50631:guul_cups:631:cups"
		"6161:brain:8188:comfyui"
		"17235:madultra:8000:qwen"
		)
elif [ "${SSH_USER}" == "chris" ]; then
	tunnels+=(
		"57993:guul_towbenshlag_dovecot:993:dovecot"
		"50631:guul_cups:631:cups"
		"6161:brain:8188:comfyui"
		"17235:madultra:8000:qwen"
		)
elif [ "${SSH_USER}" == "daniel" ]; then
	tunnels+=(
		"6161:brain:8188:comfyui"
		"17235:madultra:8000:qwen"
		)
fi

# Fluffy SPA. We open ports for SSH, IMAP and SDV' SSH cert-service
echo "----------------------------------------------------------------"
echo -e "${note} Fluffy client: Knock knock..."
~/venv-3.12/bin/sdv_fluffy_client open access --host neoguul --access ssh imap crt

# We have a small window for fetching ssh certificates
echo "----------------------------------------------------------------"
if [[ "${action}" == "build" ]]; then
	# Use the installed console script from the user's Python 3.12 venv.
	CERT_TOOL="${HOME}/venv-3.12/bin/sdv_org_cert_get_certificate"
	if [[ ! -x "${CERT_TOOL}" ]]; then
		echo -e "${error} Certificate client not found or not executable: ${CERT_TOOL}"
		exit 1
	fi

	echo -e "${note} Renewing the SSH certificate via signer neoguul..."
	if ! "${CERT_TOOL}" --signer neoguul; then
		echo -e "${error} Certificate renewal failed; tunnels were not rebuilt."
		exit 1
	fi
fi

if [ "${action}" == "show" ]; then
	pgrep -a ssh | egrep "[0-9]+:[a-zA-Z0-9_]+:[0-9]+" \
		| sed s/"\([0-9]\+\):\([a-zA-Z0-9_]\+\):\([0-9]\+\)"/"\\1: ${o_hl_host}\\2${o_reset} :\\3"/g \
		| sed s/"\([a-zA-Z0-9_]\+\)@\([a-zA-Z0-9_]\+\)"/"${o_hl_user}\\1${o_reset}@${o_hl_host}\\2${o_reset}"/g \
		| column -t
	exit 0
elif [ "${action}" == "close" ]; then
# Iterate over tunnel specifications
	for tunnel in ${tunnels[@]}; do
# parse tunnel specification and service
		read local_port remote_host remote_port service < <(echo ${tunnel} | tr ':' ' ')
		close_tunnel "${local_port}" "${remote_host}" "${remote_port}" "${service}"
	done
else
# Iterate over tunnel specifications
	for tunnel in ${tunnels[@]}; do
# parse tunnel specification and service
		read local_port remote_host remote_port service < <(echo ${tunnel} | tr ':' ' ')
		rebuild_tunnel "${local_port}" "${remote_host}" "${remote_port}" "${service}"
	done
fi

