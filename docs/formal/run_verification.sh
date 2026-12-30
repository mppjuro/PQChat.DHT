#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# PQChat.DHT Formal Verification Suite (ProVerif 2.05)
#
# Formally verifies 11 symbolic models:
#   (1)  Unified Protocol: Hybrid KEM, SAS, Cover ACKs, Introducer, Resync,
#        SQIsign direct text, and hybrid KeyRevocation 0x0F v2.
#   (2)  Secrecy & Key Confirmation (Dual Ratchet Chains & Hybrid Handshake).
#   (3)  Forward Secrecy of Past Messages after subsequent state compromise.
#   (4)  Post-Compromise Security (PCS / Self-Healing) via Hybrid KEM Rekey.
#   (5)  Anti-Replay, Selective PQSA ACK & Epoch Consistency.
#   (6)  Target Unlinkability, Slot Lifecycle & Group/Cover Indistinguishability.
#   (7)  Group Chat Protocol, Epoch-Bound AAD, Post-Leave Membership & Rotation.
#   (8)  Duress Wipe, Row-Bound V2 Integrity & V2 Anti-Downgrade Enforcement.
#   (9)  Public BEP-44 Ops, Group/Resync 0x0E & Reachability Sanity Checks.
#   (10) Negative Control Model (Weakened pk Equality -> Expected Falsification).
#   (11) Broken-ECC Post-Quantum Security (Leaked X25519 + Ed25519).
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT_FILE="${SCRIPT_DIR}/report.txt"

# 1. Resolve ProVerif executable
PROVERIF_CMD=""
if [[ -x "/usr/local/bin/proverif" ]]; then
    PROVERIF_CMD="/usr/local/bin/proverif"
elif [[ -x "/usr/bin/proverif" ]]; then
    PROVERIF_CMD="/usr/bin/proverif"
elif command -v proverif >/dev/null 2>&1; then
    PROVERIF_CMD="proverif"
elif command -v proverif.exe >/dev/null 2>&1; then
    PROVERIF_CMD="proverif.exe"
elif [[ -x "${SCRIPT_DIR}/bin/proverif" ]]; then
    PROVERIF_CMD="${SCRIPT_DIR}/bin/proverif"
elif [[ -x "${SCRIPT_DIR}/bin/proverif.exe" ]]; then
    PROVERIF_CMD="${SCRIPT_DIR}/bin/proverif.exe"
elif command -v wsl >/dev/null 2>&1; then
    if wsl /usr/local/bin/proverif --help >/dev/null 2>&1; then
        PROVERIF_CMD="wsl /usr/local/bin/proverif"
    elif wsl proverif --help >/dev/null 2>&1; then
        PROVERIF_CMD="wsl proverif"
    fi
fi

if [[ -z "${PROVERIF_CMD}" ]]; then
    echo "[-] ProVerif executable not found in PATH or standard locations."
    if [[ "$(uname -s)" == "Linux" ]]; then
        echo "[*] Attempting fast compilation of ProVerif 2.05 from source..."
        TMP_BUILD_DIR="$(mktemp -d)"
        (
            PROVERIF_SHA256="4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4"
            cd "${TMP_BUILD_DIR}"
            DOWNLOADED=false
            for url in \
                "https://opam.ocaml.org/cache/sha256/48/${PROVERIF_SHA256}" \
                "https://proverif.inria.fr/proverif2.05.tar.gz" \
                "https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz"; do
                if curl -fsSL --retry 3 --retry-delay 3 --connect-timeout 15 --max-time 120 "${url}" -o proverif2.05.tar.gz \
                    && echo "${PROVERIF_SHA256}  proverif2.05.tar.gz" | sha256sum -c - >/dev/null 2>&1; then
                    DOWNLOADED=true
                    break
                fi
                rm -f proverif2.05.tar.gz
            done
            if [[ "${DOWNLOADED}" != "true" ]]; then
                exit 1
            fi
            tar -xzf proverif2.05.tar.gz
            cd proverif2.05
            ./build -nointeract native >/dev/null 2>&1
            mkdir -p "${SCRIPT_DIR}/bin"
            cp proverif "${SCRIPT_DIR}/bin/proverif"
            chmod +x "${SCRIPT_DIR}/bin/proverif"
        ) || true
        rm -rf "${TMP_BUILD_DIR}"
        if [[ -x "${SCRIPT_DIR}/bin/proverif" ]]; then
            PROVERIF_CMD="${SCRIPT_DIR}/bin/proverif"
        fi
    fi
fi

if [[ -z "${PROVERIF_CMD}" ]]; then
    echo "[!] Error: ProVerif not available. Please install proverif or provide it in PATH."
    exit 1
fi

echo "=============================================================================="
echo " Starting PQChat.DHT Formal Verification Suite (ProVerif)"
echo " Engine:    ${PROVERIF_CMD}"
echo " Directory: ${SCRIPT_DIR}"
echo "=============================================================================="

run_model() {
    local pv_file="$1"
    local full_path="${SCRIPT_DIR}/${pv_file}"
    local target_path="${full_path}"

    if [[ "${PROVERIF_CMD}" == *.exe ]]; then
        if command -v wslpath >/dev/null 2>&1; then
            target_path="$(wslpath -w "${full_path}")"
        elif command -v cygpath >/dev/null 2>&1; then
            target_path="$(cygpath -w "${full_path}")"
        fi
    elif [[ "${PROVERIF_CMD}" == wsl* ]]; then
        if command -v wslpath >/dev/null 2>&1; then
            target_path="$(wslpath -u "${full_path}")"
        else
            target_path="$(echo "${full_path}" | sed -E 's|^([A-Za-z]):|/mnt/\L\1|; s|\\|/|g')"
        fi
    fi

    ${PROVERIF_CMD} "${target_path}" | tr -d '\r'
}

rm -f "${REPORT_FILE}"
TIMESTAMP="$(date -u +"%Y-%m-%d %H:%M:%S UTC")"

cat << EOF > "${REPORT_FILE}"
==============================================================================
PQChat.DHT Protocol Formal Verification Report
Generated: ${TIMESTAMP}
Verifier: ProVerif 2.05 (Symbolic Dolev-Yao Protocol Analyzer)
==============================================================================

EOF

PROVERIF_FAILED=0

execute_section() {
    local idx="$1"
    local total="$2"
    local pv_file="$3"
    local label="$4"

    echo "[*] ${idx}/${total} Verifying ${label} (${pv_file})..."
    {
        echo ""
        echo "=============================================================================="
        echo "=== MODEL: ${pv_file} ==="
        echo "${idx}. ${label} (${pv_file})"
        echo "=============================================================================="
    } >> "${REPORT_FILE}"

    local out=""
    local rc=0
    out="$(run_model "${pv_file}" 2>&1)" || rc=$?
    echo "${out}" >> "${REPORT_FILE}"
    if [[ "${rc}" -ne 0 ]]; then
        echo "Error: ProVerif exited with status ${rc} for ${pv_file}" >> "${REPORT_FILE}"
        echo "[-] ProVerif failed for ${pv_file} (exit code ${rc})" >&2
        PROVERIF_FAILED=1
    fi
}

TOTAL_MODELS=11
execute_section 1  "${TOTAL_MODELS}" "pqchat_protocol.pv"                        "Unified Protocol"
execute_section 2  "${TOTAL_MODELS}" "pqchat_secrecy.pv"                         "Secrecy & Confirmation"
execute_section 3  "${TOTAL_MODELS}" "pqchat_forward_secrecy.pv"                 "Forward Secrecy"
execute_section 4  "${TOTAL_MODELS}" "pqchat_post_compromise.pv"                 "Post-Compromise Security"
execute_section 5  "${TOTAL_MODELS}" "pqchat_replay.pv"                          "Anti-Replay, Selective PQSA & Epoch Consistency"
execute_section 6  "${TOTAL_MODELS}" "pqchat_unlinkability.pv"                   "Target Unlinkability, Slot Lifecycle & Group/Cover Equivalence"
execute_section 7  "${TOTAL_MODELS}" "pqchat_group_protocol.pv"                  "Group Chat Protocol, Epoch-Bound AAD & Post-Leave Rotation"
execute_section 8  "${TOTAL_MODELS}" "pqchat_duress_wipe.pv"                     "Duress Key Erasure & Row-Bound V2 Integrity"
execute_section 9  "${TOTAL_MODELS}" "pqchat_dht_public_ops_and_reachability.pv" "Public BEP-44 GET/PUT, Groups, Resync 0x0E & Reachability"
execute_section 10 "${TOTAL_MODELS}" "pqchat_control_weakened_assumption.pv"     "Negative Control Model"
execute_section 11 "${TOTAL_MODELS}" "pqchat_ecc_broken.pv"                      "Broken-ECC Post-Quantum Security"

# Dynamic per-model validation and synchronized Markdown + JSON summary generation
if command -v python3 >/dev/null 2>&1; then
    VERIFY_RC=0
    python3 "${SCRIPT_DIR}/verify_lemmas.py" "${REPORT_FILE}" \
        --summary-md "${SCRIPT_DIR}/verification_summary.md" \
        --json "${SCRIPT_DIR}/verification_summary.json" || VERIFY_RC=$?
    if [[ "${PROVERIF_FAILED}" -ne 0 || "${VERIFY_RC}" -ne 0 ]]; then
        exit 1
    fi
else
    echo "[-] python3 not found, please install python3 for automated lemma verification."
    exit 1
fi
