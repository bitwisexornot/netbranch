# guide.sh|installers/native/netbranch-install/guide.sh|rev 1.1.0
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
    local REPLY role path receipt confirm action rc
    local -a scope=() release=()
    printf '%s\n' 'NetBranch guided setup' \
        '1) central     Coordinator with WAVE sign-in' \
        '2) join        Workstation, server or gateway' \
        '3) companion   Local agent on an installed coordinator' \
        '4) status      Inspect the primary installation' \
        'Use help or ? at guide prompts, q or quit to stop.'
    while :; do
        netbranch_prompt 'Task [1-4 or name]' \
            'Central needs an approved WAVE link and PostgreSQL writer. Join uses a coordinator URL or invitation. Companion uses a separate join recipe. Status reads the primary receipt.'
        case "$REPLY" in
            1|central) role=central; path=/root/central.toml; break ;;
            2|join) role=join; path=/root/join.toml; break ;;
            3|companion) role=join; path=/root/local-peer.toml; scope=(--companion); break ;;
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

    echo 'Checking installation status.'
    netbranch_receipt "${scope[@]}"
    if [[ $role == status ]]; then return 0; fi
    case "$receipt" in
        no-source-receipt) action=install; confirm=install ;;
        commissioning-interrupted)
            echo 'Interrupted installation. Use the original recipe and enrollment files without editing.'
            action=resume-install; confirm=resume ;;
        services-active) echo 'Services already active. The existing installation was left unchanged.'; return 0 ;;
        *) echo 'Check the existing receipt and service logs before recovery. No changes made.' >&2; exit 1 ;;
    esac

    while :; do
        netbranch_prompt "Recipe [$path]" \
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
        echo 'To use an existing reviewed build, type release first. Otherwise install builds from source.'
    fi
    netbranch_prompt "Type $confirm to activate [stop]" \
        "Only the exact word $confirm authorizes system changes and service startup. Enter stops here and keeps the recipe."
    if [[ $action == install && $REPLY == release ]]; then
        while :; do
            netbranch_prompt 'Reviewed release directory' \
                'Use the absolute /netbranch-build/releases/<uuid> path staged for this role and source revision.'
            if [[ $REPLY =~ ^/netbranch-build/releases/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]; then
                release=("$REPLY")
                break
            fi
            echo 'Expected /netbranch-build/releases/<uuid>. Use q to stop.'
        done
        printf 'Selected reviewed release %s. Check its manifest before activation.\n' "${release[0]}"
        netbranch_prompt 'Type install to activate [stop]' \
            'Type install to deploy the selected release and start services. Enter stops and keeps the recipe.'
    fi
    if [[ $REPLY != "$confirm" ]]; then
        echo 'Stopped before activation. Keep the recipe and its private inputs.'
        return 0
    fi
    sudo -- "$installer" "$action" "$path" "${release[@]}" "${scope[@]}" || {
        rc=$?
        echo 'Activation stopped. Keep the recipe and enrollment inputs. Check status before retrying.' >&2
        return "$rc"
    }
    netbranch_receipt "${scope[@]}"
    if [[ $receipt != services-active ]]; then
        echo 'Services are not active. Check the receipt and service logs.' >&2
        exit 1
    fi
    if [[ $role == central ]]; then
        echo 'Verify public HTTPS and sign in to Site Manager through WAVE. Check the expected organization.'
    else
        echo 'On a workstation run netbranch up as the local user and confirm the code in WAVE. For a machine, verify its lease and approved routes.'
    fi
}
