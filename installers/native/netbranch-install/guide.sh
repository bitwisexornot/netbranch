# guide.sh|installers/native/netbranch-install/guide.sh|rev 1.4.0
# Sourced by the checkout's setup entry point. The native installer owns
# all privileged operations, protected file reads and credential prompts.

netbranch_prompt() {
    while :; do
        printf '%s ' "$1"
        if ! IFS= read -r REPLY; then
            printf '\nInput closed. Setup stopped.\n' >&2
            exit 2
        fi
        case "$REPLY" in
            q|quit) echo 'Setup stopped.'; exit 0 ;;
            help|'?') printf '%s\n' "$2" ;;
            *) return 0 ;;
        esac
    done
}

# Menu choices and explicit activation words are actions. Only settings
# and paths require matching entries. An empty answer selects the default.
netbranch_value() {
    local first
    while :; do
        netbranch_prompt "$1" "$2"
        [[ -n $REPLY ]] || return 0
        first=$REPLY
        netbranch_prompt 'Repeat the same value:' "$2"
        [[ $first == "$REPLY" ]] && return 0
        echo 'Entries differ. Enter both values again.'
    done
}

netbranch_receipt() {
    # A zero exit from status alone does not establish a healthy installation.
    local result rc
    result=$(sudo -- "$installer" status "$@" --json) || {
        rc=$?
        echo 'Cannot inspect the selected installation. Check sudo access and the primary receipt.' >&2
        return "$rc"
    }
    receipt=$(/usr/bin/python3 -IB -c '
import json, re, sys
try:
    record = json.load(sys.stdin)
    state = record["state"]
    units = record["units"]
    if not re.fullmatch(r"[a-z0-9-]+", state) or not isinstance(units, dict):
        raise ValueError
    if any(not re.fullmatch(r"[a-zA-Z0-9_.@-]+", name) or type(active) is not bool
           for name, active in units.items()):
        raise ValueError
    if state == "services-active" and (not units or not all(units.values())):
        raise ValueError
except (KeyError, TypeError, ValueError):
    sys.exit("Invalid status response. Rebuild the installer from the reviewed revision.")
labels = {"no-source-receipt": "No source installation recorded",
          "commissioning-interrupted": "First installation interrupted",
          "services-active": "Services active", "service-stopped": "Service stopped"}
print(labels.get(state, state.replace("-", " ").capitalize()), file=sys.stderr)
if units:
    print(f"Active units {sum(units.values())}/{len(units)}", file=sys.stderr)
    for name, active in sorted(units.items()):
        if not active:
            print("Check", name, file=sys.stderr)
print(state)' <<<"$result")
}

netbranch_guide() {
    local REPLY role path receipt confirm action rc status_command='sudo ./setup status'
    local -a scope=() release=()
    printf '%s\n' 'NetBranch guided setup' \
        '1) central     Coordinator with WAVE sign-in' \
        '2) join        Workstation, server or gateway' \
        '3) companion   Local agent on an installed coordinator' \
        '4) status      Inspect the primary installation' \
        'Use help or ? at guide prompts, q or quit to stop.' \
        'See SETUP_RUNBOOK.md for prerequisites and recovery.' \
        'For an optional browser link on a separate gateway, run ./setup entry --help.'
    while :; do
        netbranch_prompt 'Task [1-4 or name]' \
            'Central needs an approved WAVE link and PostgreSQL writer. Join uses a coordinator URL or invitation. Companion uses a separate join recipe. Status reads the primary receipt.'
        case "$REPLY" in
            1|central) role=central; path=/root/central.toml; break ;;
            2|join) role=join; path=/root/join.toml; break ;;
            3|companion) role=join; path=/root/local-peer.toml; scope=(--companion); status_command+=' --companion'; break ;;
            4|status) role=status; break ;;
            *) echo 'Choose central, join, companion or status.' ;;
        esac
    done

    if [[ -x $installer ]]; then
        echo 'Using the existing installer. If you changed revisions, quit and run ./setup build first.'
    else
        echo 'Installer missing. Build may install Ubuntu packages via sudo and download the pinned header.'
        echo 'Offline checks local prerequisites for the installer only. Select application dependencies in the recipe.'
        while :; do
            netbranch_prompt 'Installer [build, offline or quit]' \
                'Build uses APT as needed. Offline needs all packages and the pinned .build/toml.hpp already present.'
            case "$REPLY" in
                build) /bin/bash ./setup build; break ;;
                offline) /bin/bash ./setup build --offline; break ;;
                *) echo 'Type build or offline, or quit to leave the host unchanged.' ;;
            esac
        done
    fi

    if [[ $role == status ]]; then
        echo 'Checking installation status.'
        netbranch_receipt
        case "$receipt" in
            no-source-receipt) echo 'Run ./setup and choose central or join to begin.' ;;
            commissioning-interrupted) echo 'Run ./setup again and choose the original task and recipe to resume.' ;;
            services-active) echo 'Use sudo ./setup status --json for the revision and individual units.' ;;
            *) echo 'Inspect the reported units with sudo journalctl -u UNIT before recovery.' ;;
        esac
        return 0
    fi
    echo 'Step 1 of 4. Checking installation status.'
    netbranch_receipt "${scope[@]}"
    case "$receipt" in
        no-source-receipt) action=install; confirm=install ;;
        commissioning-interrupted)
            echo 'Interrupted installation. Use the original recipe and enrollment files without editing.'
            action=resume-install; confirm=resume ;;
        services-active) echo 'Services already active. The existing installation was left unchanged.'; return 0 ;;
        *) echo 'Check the existing receipt and service logs before recovery. No changes made.' >&2; exit 1 ;;
    esac

    echo 'Enter each nonblank setting and path twice. Press Enter once for a default.'
    if [[ $action == install ]]; then
        echo 'Step 2 of 4. Press Enter for the suggested recipe or enter a private absolute path.'
        echo 'Default public domain wavenet.zone, private LAN DNS wave.lan. Check the registered origins before installation.'
        if [[ $role == central ]]; then
            echo 'Have the approved coordinator HTTPS origin, WAVE link (WAV1) and PostgreSQL writer settings ready.'
        else
            echo 'For a workstation type default at the origin prompt or enter the exact registered coordinator HTTPS origin.'
            echo 'For a server, leave the origin blank and provide its one-use invitation (NBI1).'
            echo 'Keep gateway site -1 unless this server has an approved site invitation.'
        fi
        echo 'Secrets are visible. Stop terminal recording before pasting or use root-only input files.'
    else
        echo 'Step 2 of 4. Select the unchanged original recipe to recover the interrupted installation.'
    fi
    while :; do
        netbranch_value "Recipe [$path]" \
            'Press Enter for the displayed path or enter an absolute .toml path in a private root-owned directory. Keep enrollment inputs beside it.'
        REPLY=${REPLY:-$path}
        if [[ $REPLY =~ ^/[a-zA-Z0-9_+./-]+\.toml$ && $REPLY != *//* &&
              $REPLY != */./* && $REPLY != */../* && $REPLY != */.toml ]]; then
            path=$REPLY
            break
        fi
        echo 'Use a canonical absolute .toml path.'
    done

    if [[ $action == install ]]; then
        echo 'Preparing the private recipe. Review the printed plan and prerequisites before activation.'
        sudo -- "$installer" prepare "$role" "$path" || {
            rc=$?
            echo 'Preparation stopped. Check the private files and missing settings before trying again.' >&2
            return "$rc"
        }
    fi
    printf 'Selected %s%s with %s.\n' "$role" "${scope[*]:+ (companion)}" "$path"
    if [[ $action == install ]]; then
        echo 'Check the role, destination, ports and runtime packages. Enter stops here and keeps the recipe.'
        echo 'The plan includes local build tools. A matching release skips NetBranch compilation, so missing Go and GCC can be expected.'
        if [[ $role == central ]]; then
            echo 'Managed HTTPS still builds Caddy locally and needs the compiler tools even with a staged release.'
        fi
        if (( ${#scope[@]} )); then
            echo 'The plan may show the primary installation. This agent has its own receipt.'
        fi
        echo 'To use an existing reviewed build, type release first. Otherwise install builds from source.'
    fi
    netbranch_prompt "Type $confirm to activate [stop]" \
        "Only the exact word $confirm authorizes system changes and service startup. Enter stops here and keeps the recipe."
    if [[ $action == install && $REPLY == release ]]; then
        while :; do
            netbranch_value 'Reviewed release directory' \
                'Use the absolute /netbranch-build/releases/<uuid> path staged for this role and source revision.'
            if [[ $REPLY =~ ^/netbranch-build/releases/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]; then
                release=("$REPLY")
                break
            fi
            echo 'Expected /netbranch-build/releases/<uuid>. Use q to stop.'
        done
        printf 'Check %s/metadata/manifest.json for this role and Git revision.\n' "${release[0]}"
        echo 'The target still needs a clean matching checkout and runtime packages.'
        netbranch_prompt 'Type install to activate [stop]' \
            'Type install to deploy the selected release and start services. Enter stops and keeps the recipe.'
    fi
    if [[ $REPLY != "$confirm" ]]; then
        echo 'Stopped before activation. Keep the recipe and its private inputs.'
        printf 'When ready, run sudo ./setup %s' "$action"
        printf ' %q' "$path" "${release[@]}" "${scope[@]}"
        printf '\n'
        return 0
    fi
    if [[ $action == resume-install ]]; then
        echo 'Step 3 of 4. Verifying the original installation and resuming activation.'
    elif (( ${#release[@]} )); then
        echo 'Step 3 of 4. Verifying the staged release, deploying it and starting services.'
    else
        echo 'Step 3 of 4. Checking dependencies, building from source and starting services. This can take several minutes.'
    fi
    sudo -- "$installer" "$action" "$path" "${release[@]}" "${scope[@]}" || {
        rc=$?
        echo 'Activation stopped. Keep the recipe and enrollment inputs.' >&2
        printf 'Run %s before retrying. For interrupted commissioning choose the same task in ./setup.\n' "$status_command" >&2
        return "$rc"
    }
    printf 'Step 4 of 4. Verifying services with %s.\n' "$status_command"
    netbranch_receipt "${scope[@]}"
    if [[ $receipt != services-active ]]; then
        echo 'Services are not active. Check the receipt and service logs.' >&2
        exit 1
    fi
    if [[ $role == central ]]; then
        echo 'Open the registered Site Manager address and choose View inventory only.'
        echo 'Sign in through WAVE and verify the expected organization before admitting peers.'
    else
        echo 'On a workstation run netbranch up as the local user. Confirm the code in WAVE, then run netbranch status --json.'
        echo 'For a machine, check the lease and approved routes. Test connectivity to another authorized peer.'
        echo '  sudo /usr/local/libexec/netbranch/netbranch-mesh-agent -action status-v6 -config /etc/netbranch/agent.toml'
    fi
}
