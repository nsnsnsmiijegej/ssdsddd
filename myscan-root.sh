#!/bin/bash
# ======================================================================
# myscan-root.sh - Interactive TCP/UDP Scanner (Menu-driven)
# Version: 2.0
# Author: Kali User
# Description: A simple yet powerful port scanner with interactive menu.
#              Supports TCP/UDP scans, version detection, OS guessing.
# Legal: ONLY use on systems you own or have written authorization.
# ======================================================================

# ---------- Root check ----------
if [[ $EUID -ne 0 ]]; then
    echo "Error: This tool must be run as root."
    echo "Please use: sudo bash $0"
    exit 1
fi

# ---------- 显示介绍横幅 ----------
clear
cat << "EOF"
╔═══════════════════════════════════════════════════════════════════╗
║                                                                   ║
║   ███╗   ███╗██╗   ██╗███████╗ ██████╗ █████╗ ███╗   ██╗        ║
║   ████╗ ████║╚██╗ ██╔╝██╔════╝██╔════╝██╔══██╗████╗  ██║        ║
║   ██╔████╔██║ ╚████╔╝ ███████╗██║     ███████║██╔██╗ ██║        ║
║   ██║╚██╔╝██║  ╚██╔╝  ╚════██║██║     ██╔══██║██║╚██╗██║        ║
║   ██║ ╚═╝ ██║   ██║   ███████║╚██████╗██║  ██║██║ ╚████║        ║
║   ╚═╝     ╚═╝   ╚═╝   ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝        ║
║                                                                   ║
║            Interactive Port Scanner  v2.0                         ║
║                                                                   ║
║   Description:                                                    ║
║     A menu-driven TCP/UDP scanner with service detection,         ║
║     OS guessing (TTL-based), and progress display.                ║
║     Inspired by Nmap but written in pure Bash.                    ║
║                                                                   ║
║   Features:                                                       ║
║     - TCP Connect scan (no root required, but enforced here)      ║
║     - UDP scan (best effort)                                     ║
║     - Service version banner grabbing                            ║
║     - Operating system detection (based on ping TTL)             ║
║     - Verbose mode (shows closed/filtered ports)                 ║
║     - Custom port ranges and lists                               ║
║                                                                   ║
║   Usage:                                                          ║
║     sudo bash myscan-root.sh                                      ║
║     (Interactive menu guides you through all options)             ║
║                                                                   ║
║   Legal Warning:                                                  ║
║     This tool is for authorized security testing and research     ║
║     ONLY. Unauthorized scanning of networks/systems is illegal    ║
║     and violates the Computer Fraud and Abuse Act and similar     ║
║     laws worldwide. Use at your own risk.                        ║
║                                                                   ║
╚═══════════════════════════════════════════════════════════════════╝
EOF
echo ""
echo "Press Enter to continue..."
read -r

# ---------- Service mapping ----------
declare -A SERVICE_NAMES=(
    [21]="FTP" [22]="SSH" [23]="Telnet" [25]="SMTP" [53]="DNS"
    [80]="HTTP" [110]="POP3" [111]="RPCbind" [135]="MSRPC"
    [139]="NetBIOS" [143]="IMAP" [443]="HTTPS" [445]="SMB"
    [993]="IMAPS" [995]="POP3S" [1723]="PPTP" [3306]="MySQL"
    [3389]="RDP" [5432]="PostgreSQL" [5900]="VNC" [6379]="Redis"
    [8080]="HTTP-Alt" [8443]="HTTPS-Alt"
)

# ---------- Scan function ----------
scan_port() {
    local ip="$1"
    local port="$2"
    local proto="$3"
    if [[ "$proto" == "tcp" ]]; then
        timeout $TIMEOUT bash -c "echo >/dev/tcp/$ip/$port" 2>/dev/null
        return $?
    else
        timeout $TIMEOUT bash -c "echo >/dev/udp/$ip/$port" 2>/dev/null
        if command -v nc &>/dev/null; then
            nc -u -z -w $TIMEOUT $ip $port 2>/dev/null
            return $?
        else
            timeout $TIMEOUT bash -c "echo 'test' >/dev/udp/$ip/$port && read -t 1" 2>/dev/null
            return $?
        fi
    fi
}

# ---------- OS detection ----------
guess_os() {
    local ip="$1"
    local ttl
    ttl=$(ping -c 1 -W 1 "$ip" 2>/dev/null | grep -o 'ttl=[0-9]*' | head -1 | cut -d= -f2)
    if [[ -z "$ttl" ]]; then
        echo "unknown"
    elif [[ $ttl -le 64 ]]; then
        echo "Linux/Unix (TTL=$ttl)"
    elif [[ $ttl -le 128 ]]; then
        echo "Windows (TTL=$ttl)"
    elif [[ $ttl -le 255 ]]; then
        echo "Cisco/Other (TTL=$ttl)"
    else
        echo "unknown (TTL=$ttl)"
    fi
}

# ---------- Show menu and get input ----------
echo "=========================================="
echo "  myscan-root.sh - Interactive Scanner"
echo "=========================================="
echo ""
echo "Please enter scan parameters (press Enter to use defaults):"
echo ""

# 1. Target IP
read -p "Target IP [default: 127.0.0.1]: " TARGET
TARGET=${TARGET:-127.0.0.1}

# 2. OS detection?
read -p "Enable OS detection (ping TTL)? (y/n) [default: n]: " OS_INPUT
if [[ "$OS_INPUT" == "y" || "$OS_INPUT" == "Y" ]]; then
    OS_DETECT=1
else
    OS_DETECT=0
fi

# 3. Port range
echo "Port options:"
echo "  1) Top 10 common ports (22,80,443,21,25,3389,3306,8080,8443,5900)"
echo "  2) Custom range (e.g., 1-1024)"
echo "  3) Custom list (e.g., 22,80,443)"
read -p "Choose [1/2/3, default: 1]: " PORT_CHOICE

case "$PORT_CHOICE" in
    2)
        read -p "Enter port range (e.g., 1-1024): " PORT_RANGE
        if [[ "$PORT_RANGE" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            START=${BASH_REMATCH[1]}; END=${BASH_REMATCH[2]}
            PORTS=()
            for ((p=START; p<=END; p++)); do PORTS+=($p); done
        else
            echo "Invalid range, using defaults."
            PORTS=(22 80 443 21 25 3389 3306 8080 8443 5900)
        fi
        ;;
    3)
        read -p "Enter ports (e.g., 22,80,443): " PORT_LIST
        IFS=',' read -ra PORTS <<< "$PORT_LIST"
        ;;
    *)
        PORTS=(22 80 443 21 25 3389 3306 8080 8443 5900)
        ;;
esac

# 4. Protocol
read -p "Protocol (tcp/udp) [default: tcp]: " PROTO
PROTO=${PROTO:-tcp}

# 5. Timeout
read -p "Timeout per port (seconds) [default: 1]: " TIMEOUT
TIMEOUT=${TIMEOUT:-1}

# 6. Verbose
read -p "Verbose mode? (y/n) [default: n]: " VERBOSE_INPUT
if [[ "$VERBOSE_INPUT" == "y" || "$VERBOSE_INPUT" == "Y" ]]; then
    VERBOSE=1
else
    VERBOSE=0
fi

# 7. Version detection
read -p "Version detection (banner grab)? (y/n) [default: n]: " VERSION_INPUT
if [[ "$VERSION_INPUT" == "y" || "$VERSION_INPUT" == "Y" ]]; then
    VERSION=1
else
    VERSION=0
fi

# ---------- Confirm before scanning ----------
echo ""
echo "=========================================="
echo "Scan Configuration:"
echo "  Target: $TARGET"
echo "  Ports: ${#PORTS[@]} ports"
echo "  Protocol: $PROTO"
echo "  Timeout: ${TIMEOUT}s"
echo "  Verbose: $([ $VERBOSE -eq 1 ] && echo "ON" || echo "OFF")"
echo "  Version Detection: $([ $VERSION -eq 1 ] && echo "ON" || echo "OFF")"
echo "  OS Detection: $([ $OS_DETECT -eq 1 ] && echo "ON" || echo "OFF")"
echo "=========================================="
echo ""
read -p "Start scan now? (y/n) [default: y]: " CONFIRM
if [[ "$CONFIRM" == "n" || "$CONFIRM" == "N" ]]; then
    echo "Scan cancelled."
    exit 0
fi

# ---------- Start scanning ----------
echo ""
echo "Starting scan at $(date)"
echo "Target: $TARGET"
if [[ $OS_DETECT -eq 1 ]]; then
    echo "OS detection in progress..."
    OS_GUESS=$(guess_os "$TARGET")
    echo "OS guess: $OS_GUESS"
    echo ""
fi
echo ""

TOTAL=${#PORTS[@]}
CURRENT=0
declare -a OPEN=()
declare -a BANNERS=()

for port in "${PORTS[@]}"; do
    ((CURRENT++))
    echo -ne "Progress: $CURRENT / $TOTAL ( $((CURRENT * 100 / TOTAL))% )\r"
    
    if scan_port "$TARGET" "$port" "$PROTO"; then
        OPEN+=($port)
        if [[ $VERBOSE -eq 1 ]]; then
            echo "Port $port/$PROTO is open"
        fi
        if [[ $VERSION -eq 1 ]] && [[ "$PROTO" == "tcp" ]]; then
            banner=$(timeout $TIMEOUT bash -c "echo -e '\n' | timeout $TIMEOUT nc -n $TARGET $port 2>/dev/null | head -1" 2>/dev/null)
            BANNERS+=("$banner")
        else
            BANNERS+=("")
        fi
    else
        if [[ $VERBOSE -eq 1 ]]; then
            echo "Port $port/$PROTO is closed or filtered"
        fi
    fi
done

echo ""
echo ""

# ---------- Display results ----------
if [[ ${#OPEN[@]} -eq 0 ]]; then
    echo "No open ports found."
else
    echo "========== Scan Results for $TARGET =========="
    echo ""
    PORT_W=6; STAT_W=8; SERV_W=12; VER_W=12
    for idx in "${!OPEN[@]}"; do
        p=${OPEN[$idx]}
        svc="${SERVICE_NAMES[$p]:-unknown}"
        [[ ${#svc} -gt $SERV_W ]] && SERV_W=${#svc}
        if [[ $VERSION -eq 1 ]]; then
            banner="${BANNERS[$idx]}"
            if [[ -n "$banner" ]]; then
                banner="${banner:0:20}"
                [[ ${#banner} -gt $VER_W ]] && VER_W=${#banner}
            fi
        fi
    done
    [[ $VERSION -eq 1 ]] && [[ $VER_W -lt 12 ]] && VER_W=12

    if [[ $VERSION -eq 1 ]]; then
        printf "+-%s-+-%s-+-%s-+-%s-+\n" \
            "$(printf '%*s' $PORT_W '' | tr ' ' '-')" \
            "$(printf '%*s' $STAT_W '' | tr ' ' '-')" \
            "$(printf '%*s' $SERV_W '' | tr ' ' '-')" \
            "$(printf '%*s' $VER_W '' | tr ' ' '-')"
        printf "| %-${PORT_W}s | %-${STAT_W}s | %-${SERV_W}s | %-${VER_W}s |\n" "Port" "Status" "Service" "Version"
        printf "+-%s-+-%s-+-%s-+-%s-+\n" \
            "$(printf '%*s' $PORT_W '' | tr ' ' '-')" \
            "$(printf '%*s' $STAT_W '' | tr ' ' '-')" \
            "$(printf '%*s' $SERV_W '' | tr ' ' '-')" \
            "$(printf '%*s' $VER_W '' | tr ' ' '-')"
        for idx in "${!OPEN[@]}"; do
            p=${OPEN[$idx]}
            svc="${SERVICE_NAMES[$p]:-unknown}"
            banner="${BANNERS[$idx]}"
            [[ -z "$banner" ]] && banner="(none)"
            printf "| %-${PORT_W}s | %-${STAT_W}s | %-${SERV_W}s | %-${VER_W}s |\n" "$p" "open" "$svc" "${banner:0:20}"
        done
        printf "+-%s-+-%s-+-%s-+-%s-+\n" \
            "$(printf '%*s' $PORT_W '' | tr ' ' '-')" \
            "$(printf '%*s' $STAT_W '' | tr ' ' '-')" \
            "$(printf '%*s' $SERV_W '' | tr ' ' '-')" \
            "$(printf '%*s' $VER_W '' | tr ' ' '-')"
    else
        printf "+-%s-+-%s-+-%s-+\n" \
            "$(printf '%*s' $PORT_W '' | tr ' ' '-')" \
            "$(printf '%*s' $STAT_W '' | tr ' ' '-')" \
            "$(printf '%*s' $SERV_W '' | tr ' ' '-')"
        printf "| %-${PORT_W}s | %-${STAT_W}s | %-${SERV_W}s |\n" "Port" "Status" "Service"
        printf "+-%s-+-%s-+-%s-+\n" \
            "$(printf '%*s' $PORT_W '' | tr ' ' '-')" \
            "$(printf '%*s' $STAT_W '' | tr ' ' '-')" \
            "$(printf '%*s' $SERV_W '' | tr ' ' '-')"
        for p in "${OPEN[@]}"; do
            svc="${SERVICE_NAMES[$p]:-unknown}"
            printf "| %-${PORT_W}s | %-${STAT_W}s | %-${SERV_W}s |\n" "$p" "open" "$svc"
        done
        printf "+-%s-+-%s-+-%s-+\n" \
            "$(printf '%*s' $PORT_W '' | tr ' ' '-')" \
            "$(printf '%*s' $STAT_W '' | tr ' ' '-')" \
            "$(printf '%*s' $SERV_W '' | tr ' ' '-')"
    fi
fi

echo ""
echo "Scan finished."
echo "Legal: only use on authorized systems."