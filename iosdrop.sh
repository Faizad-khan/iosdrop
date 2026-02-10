#!/bin/bash

echo "========================================"
echo " iOS DROP – Static IPA Analyzer"
echo "========================================"
echo

########################################
# COLORS
########################################
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
RESET='\033[0m'

########################################
# SUMMARY COUNTERS
########################################
TOTAL_CHECKS=0
SECURE_COUNT=0
VULN_COUNT=0
RISKY_COUNT=0

print_section() {
    echo
    echo -e "${BOLD}${BLUE}==================================================${RESET}"
    echo -e "${BOLD}${BLUE}$1${RESET}"
    echo -e "${BOLD}${BLUE}==================================================${RESET}"
}

########################################
# STATUS FUNCTIONS
########################################
mark_secure() {
    echo -e "Status   : ${GREEN}SECURE${RESET}"
    ((TOTAL_CHECKS++))
    ((SECURE_COUNT++))
}

mark_vuln() {
    IMPACT="$1"
    echo -e "Status   : ${RED}VULNERABLE${RESET}"
    echo -e "Comments : ${RED}Attention Required${RESET}"
    echo -e "Impact   : $IMPACT"
    ((TOTAL_CHECKS++))
    ((VULN_COUNT++))
}

mark_risky() {
    IMPACT="$1"
    echo -e "Status   : ${YELLOW}RISKY${RESET}"
    echo -e "Comments : ${YELLOW}Not Recommended${RESET}"
    echo -e "Impact   : $IMPACT"
    ((TOTAL_CHECKS++))
    ((RISKY_COUNT++))
}

########################################
# INPUT
########################################
IPA_PATH="$1"

if [ -z "$IPA_PATH" ]; then
    echo "[!] Usage: $0 <app.ipa>"
    exit 1
fi

if [ ! -f "$IPA_PATH" ]; then
    echo "[!] IPA file not found"
    exit 1
fi

########################################
# REPORT FILE
########################################
IPA_NAME=$(basename "$IPA_PATH" .ipa)
REPORT_FILE="${IPA_NAME}_report.txt"
exec > >(tee "$REPORT_FILE") 2>&1

echo "=================================================="
echo "               iOS SECURITY REPORT"
echo "=================================================="
echo "Application : $IPA_NAME"
echo "IPA Path    : $IPA_PATH"
echo "Scan Date   : $(date)"
echo "Tool        : iOS DROP – Static Analyzer"
echo "=================================================="
echo

########################################
# UNZIP
########################################
rm -rf extracted_ipa
echo "[+] Unzipping IPA..."
unzip -q "$IPA_PATH" -d extracted_ipa

########################################
# FIND APP
########################################
APP_DIR=$(find extracted_ipa/Payload -maxdepth 1 -type d -name "*.app" | head -n 1)

if [ -z "$APP_DIR" ]; then
    echo "[!] No .app bundle found"
    exit 1
fi

echo "[+] App bundle: $APP_DIR"

########################################
# MACH-O AUTO DETECTION + CONFIRMATION
########################################
echo
echo "[+] Detecting Mach-O binaries..."

mapfile -t MACHO_LIST < <(find "$APP_DIR" -type f -exec file {} \; | grep "Mach-O" | cut -d: -f1)

if [ ${#MACHO_LIST[@]} -eq 0 ]; then
    echo "[!] No Mach-O binaries found"
    exit 1
fi

APP_NAME=$(basename "$APP_DIR" .app)
AUTO_MACHO="$APP_DIR/$APP_NAME"

if [ ! -f "$AUTO_MACHO" ]; then
    AUTO_MACHO=$(ls -S "${MACHO_LIST[@]}" 2>/dev/null | head -n 1)
fi

echo "[+] Auto-detected Mach-O: $(basename "$AUTO_MACHO")"
read -rp "Use this binary? (Y/n): " CONFIRM

if [[ "$CONFIRM" == "n" || "$CONFIRM" == "N" ]]; then
    echo
    echo "Available Mach-O files:"
    for i in "${!MACHO_LIST[@]}"; do
        REL_PATH="${MACHO_LIST[$i]#$APP_DIR/}"
        echo "$((i+1))) $REL_PATH"
    done

    read -rp "Select number: " CHOICE
    INDEX=$((CHOICE-1))

    if [ -z "${MACHO_LIST[$INDEX]}" ]; then
        echo "[!] Invalid selection"
        exit 1
    fi

    MACHO_PATH="${MACHO_LIST[$INDEX]}"
else
    MACHO_PATH="$AUTO_MACHO"
fi

MACHO_NAME=$(basename "$MACHO_PATH")

echo
echo "[+] Selected Mach-O: $MACHO_PATH"
file "$MACHO_PATH"

########################################
# URL EXTRACTION
########################################
echo
echo "[+] Extracting embedded URLs..."
mkdir -p extracted_ipa
strings "$MACHO_PATH" | grep -E "([a-zA-Z]+)://" | sort -u > extracted_ipa/url.txt

########################################
# BUILD MACH-O FILE LIST
########################################
mapfile -t MACHO_FILES < <(find "$APP_DIR" -type f -exec file {} \; | grep "Mach-O" | cut -d: -f1)

########################################
# FUNCTION CHECK (False Positive Reduced)
########################################
check_absent_recursive() {
    FUNC=$1
    echo "[$FUNC]"
    FOUND=false

    for FILE_PATH in $MACHO_FILES; do

        # Ignore Apple system libraries
        if [[ "$FILE_PATH" == *"/System/"* || "$FILE_PATH" == *"/usr/lib/"* ]]; then
            continue
        fi

        MATCH_LINE=$(strings "$FILE_PATH" 2>/dev/null | grep -inw "$FUNC" | head -1)

        if [ -n "$MATCH_LINE" ]; then

            REL_PATH=$(echo "$FILE_PATH" | sed "s|$APP_DIR/||")

            if [[ "$REL_PATH" == "$MACHO_NAME" ]]; then
                SECTION="Main Binary"
                THIRD_PARTY=false
            elif [[ "$REL_PATH" == Frameworks/* ]]; then
                SECTION="Third-Party Framework"
                THIRD_PARTY=true
            else
                SECTION="Other Component"
                THIRD_PARTY=false
            fi

            if [ "$FOUND" = false ]; then

                case "$FUNC" in
                    _CC_MD5|_CC_SHA1)
                        IMPACT="Weak cryptographic algorithm may compromise data integrity or confidentiality."
                        STATUS="vuln"
                        ;;
                    _gets)
                        IMPACT="Unsafe function may lead to buffer overflow and potential code execution."
                        STATUS="vuln"
                        ;;
                    _sprintf|_vsprintf)
                        IMPACT="Unbounded formatting may cause buffer overflow and memory corruption."
                        STATUS="vuln"
                        ;;
                    _rand|_random|_srand)
                        IMPACT="Predictable random functions should not be used for security-sensitive operations."
                        STATUS="risky"
                        ;;
                    _printf)
                        IMPACT="Improper format handling may lead to format string vulnerabilities if user input is used."
                        STATUS="risky"
                        ;;
                    *)
                        IMPACT="Improper usage may introduce memory safety risks if not securely implemented."
                        STATUS="risky"
                        ;;
                esac

                # Downgrade if only third-party
                if [ "$THIRD_PARTY" = true ] && [ "$STATUS" = "vuln" ]; then
                    STATUS="risky"
                    IMPACT="$IMPACT (Observed in third-party framework)"
                fi

                if [ "$STATUS" = "vuln" ]; then
                    mark_vuln "$IMPACT"
                else
                    mark_risky "$IMPACT"
                fi

                echo
                FOUND=true
            fi

            LINE_NO=$(echo "$MATCH_LINE" | cut -d: -f1)
            CONTENT=$(echo "$MATCH_LINE" | cut -d: -f2-)

            echo "$SECTION:"
            echo "  $REL_PATH"
            echo "    line no $LINE_NO: $CONTENT"
            echo
        fi
    done

    if [ "$FOUND" = false ]; then
        mark_secure
        echo
    fi
}

########################################
# 1. BINARY HARDENING
########################################
print_section "[1] BINARY HARDENING"

echo "[PIE / ASLR]"
if llvm-objdump --macho --headers "$MACHO_PATH" | grep -q PIE; then
    mark_secure
else
    mark_vuln "Lack of PIE reduces ASLR effectiveness and makes memory exploitation easier."
fi
echo

echo "[STACK CANARY]"
if llvm-objdump --macho --syms "$MACHO_PATH" | grep -q stack_chk; then
    mark_secure
else
    mark_vuln "Absence of stack protection increases risk of successful buffer overflow attacks."
fi
echo

echo "[ARC]"
if llvm-objdump --macho --syms "$MACHO_PATH" | grep -q objc_release; then
    mark_secure
else
    mark_risky "Manual memory management may introduce memory safety issues if not handled securely."
fi
echo

echo "[BINARY ENCRYPTION]"
if llvm-objdump --macho -l "$MACHO_PATH" | grep -A1 cryptid | grep -q "1"; then
    mark_secure
else
    mark_vuln "Unencrypted binary allows easier reverse engineering and sensitive logic exposure."
fi
echo

########################################
# CHECK GROUPS
########################################
print_section "[2] WEAK CRYPTOGRAPHY"
check_absent_recursive "_CC_MD5"
check_absent_recursive "_CC_SHA1"

print_section "[3] INSECURE RANDOMNESS"
check_absent_recursive "_random"
check_absent_recursive "_srand"
check_absent_recursive "_rand"

print_section "[4] MEMORY MANAGEMENT"
check_absent_recursive "_malloc"
check_absent_recursive "_gets"
check_absent_recursive "_memcpy"
check_absent_recursive "_strncpy"
check_absent_recursive "_strlen"
check_absent_recursive "_vsnprintf"
check_absent_recursive "_sscanf"
check_absent_recursive "_strtok"
check_absent_recursive "_alloca"

print_section "[5] FORMAT STRING"
check_absent_recursive "_sprintf"
check_absent_recursive "_printf"
check_absent_recursive "_vsprintf"

########################################
# 6. INFO.PLIST SECURITY
########################################
print_section "[6] INFO.PLIST SECURITY"

PLIST_FILE="$APP_DIR/Info.plist"
XML_FILE="$APP_DIR/Info.xml"

if [ -f "$PLIST_FILE" ]; then
    plistutil -i "$PLIST_FILE" -o "$XML_FILE" 2>/dev/null

    if [ -f "$XML_FILE" ]; then

        echo "[ATS Disabled]"
        if grep -A1 NSAllowsArbitraryLoads "$XML_FILE" | grep -q "<true/>"; then
            mark_vuln "Allows insecure HTTP communication which may expose data to interception or manipulation."
        else
            mark_secure
        fi
        echo

        echo "[File Sharing Enabled]"
        if grep -A1 UIFileSharingEnabled "$XML_FILE" | grep -q "<true/>"; then
            mark_risky "Application data may be exposed through device file access."
        else
            mark_secure
        fi
        echo

        echo "[Documents In Place]"
        if grep -A1 LSSupportsOpeningDocumentsInPlace "$XML_FILE" | grep -q "<true/>"; then
            mark_risky "External applications may access or modify app documents."
        else
            mark_secure
        fi
        echo

    else
        echo "Info.xml conversion failed"
    fi
else
    echo "Info.plist not found"
fi


########################################
# SUMMARY
########################################
echo
echo -e "${BOLD}${BLUE}================ SUMMARY ================${RESET}"
echo "Total Checks   : $TOTAL_CHECKS"
echo -e "Secure         : ${GREEN}$SECURE_COUNT${RESET}"
echo -e "Risky          : ${YELLOW}$RISKY_COUNT${RESET}"
echo -e "Vulnerable     : ${RED}$VULN_COUNT${RESET}"
echo -e "${BOLD}${BLUE}=========================================${RESET}"
