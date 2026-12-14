#!/bin/bash
# landscan.sh (LOTL ICMP/UDP/TCP scanner) v0.0.1 by 0bfxgh0st*
# Minimalistic script made thinking about dockers, IOT and other limited Linux builds
# The purpose of this tool is to use installed system binaries or languages
# as network hosts and ports discovery scanners using the LOTL concept.
col_green="\e[32m"
col_red="\e[31m"
col_end="\e[0m"
ping_bin="ping"
bash_bin="bash"
nc_bin="nc"
telnet_bin="telnet"
python_bin="python"
curl_bin="curl" # no tests
nmap_bin="nmap"
wget_bin="wget"
function check_binaries(){
  bin_fail=0
  for check_bin in "$ping_bin" "$bash_bin" "$nc_bin" "$telnet_bin" "$python_bin" "$curl_bin" "$nmap_bin" "$wget_bin"; do
    which "$check_bin" &>/dev/null
    if [ "$?" == 0 ]; then
      printf "%b\n" "${col_green}+${col_end} $check_bin"
    elif [ "$?" == 1 ]; then
      bin_fail=$((bin_fail + 1))
      printf "%b\n" "${col_red}-${col_end} $check_bin"  
    fi  
  done
  if [ "$bin_fail" == 8 ]; then
    printf "%s\n" "This program can't find any of the LOTL binaries"
    exit 1
  fi
}
trap "exit" INT
function usage(){
  printf "%s\n" "Usage bash $0 HOST SCAN [TIMEOUT]"
  printf "%s\n" "example bash $0 10.0.2.3 --sweep 1"
  cat << EOF
Host discovery:
 --sweep          ICMP Ping sweep
 --sweep-wget     Wget based hosts discovery
 --sweep-curl     Curl based hosts discovery
 --sweep-nmap     Nmap hosts discovery and TCP scanning
TCP port scanning:   
 --tcp-bash       TCP port scan using bash 
 --tcp-nc         TCP port scan using netcat
 --tcp-telnet     TCP port scan using telnet
 --tcp-python     TCP port scan using python
 --tcp-nmap       TCP port scan using nmap
 --tcp-curl       TCP port scan using curl
 --tcp-wget       TCP port scan using wget
UDP port scanning:
 --udp-bash       UDP port scan using bash
 --udp-nc         UDP port scan using netcat
 --udp-python     UDP port scan using python
 --udp-nmap       UDP port scan using nmap
EOF
}
printf "%b\n" "[${col_green}LOTL${col_end}] $port"
check_binaries
if [ -z "$1" ] || [ -z "$2" ]; then
  usage
  exit
fi
host_arg="$1"
host="${host_arg%.*}"
if [ -z "$3" ]; then
  timeout=1 
else
  timeout="$3"
fi
function arp_table(){
  printf "%b\n"
  printf "%b\n" "${col_red}+${col_end} ARP TABLE"
  grep 0x2 /proc/net/arp
}
function ping_sweep(){
  printf "%b\n" "[${col_green}Ping sweep${col_end}]"
  for last_octet in $(seq 0 254); do
  if [ "$?" == 127 ]; then
    exit
  fi
    "$ping_bin" -c1 -W "$timeout" "$host.$last_octet" >/dev/null && printf "%b\n" "${col_green}+${col_end} $host.$last_octet" 2>/dev/null
  done
}
function portscan_bash(){
  socket_type="$1"
  printf "%b\n" "[${col_green}Bash $socket_type port scan${col_end}]"
  for port in $(seq 0 65535); do
  if [ "$?" == 127 ]; then
    exit
  fi
    "$bash_bin" -c "timeout $timeout echo > /dev/$socket_type/$host_arg/$port && printf \"%b\n\" \"${col_green}+${col_end} $port\"" 2>/dev/null
  done
}
function portscan_nc(){
  socket_type="$1"
  printf "%b\n" "[${col_green}Netcat $socket_type port scan${col_end}]"
  for port in $(seq 0 65535); do
    if [ "$?" == 127 ]; then
      exit
    fi
    if [ "$socket_type" == "tcp" ]; then
      "$nc_bin" -w "$timeout" "$host_arg" "$port" </dev/null &>/dev/null && printf "%b\n" "${col_green}+${col_end} $port"
    elif [ "$socket_type" == "udp" ]; then
      "$nc_bin" -u -w "$timeout" "$host_arg" "$port" </dev/null &>/dev/null && printf "%b\n" "${col_green}+${col_end} $port"
    fi
  done
}
function portscan_telnet(){ # this doesn't give 127 gives 0 on error as success conection too. But if $telnet_bin is not right will loop over errors.
  printf "%b\n" "[${col_green}Telnet tcp port scan${col_end}]"
  for port in $(seq 0 65535); do
    timeout "$timeout" "$telnet_bin" "$host_arg" "$port" </dev/null &>/dev/null
    if [ $? == 0 ]; then
      printf "%b\n" "${col_green}+${col_end} $port"
    fi
  done
}
function portscan_python(){
socket_type="$1"
printf "%b\n" "[${col_green}Python $socket_type port scan${col_end}]"
if [ "$socket_type" == "tcp" ]; then
  socket_define="socket.socket()"
elif [ "$socket_type" == "udp" ]; then
  socket_define="socket.socket(socket.AF_INET, socket.SOCK_DGRAM)"
fi
"$python_bin" << EOF
col_green="\033[32m"
col_red="\033[31m"
col_end="\033[0m"
import socket,sys
for port in range(65535):
  s=$socket_define
  s.settimeout($timeout)
  try:
    s.connect(("$host_arg",port))
    sys.stdout.write(col_green + '+' + col_end + ' ' + str(port) + '\n')
  except:
    pass
EOF
}
function portscan_curl(){
  printf "%b\n" "[${col_green}Curl tcp port scan${col_end}]"
  for port in $(seq 0 65535); do
    if [ "$?" == 127 ]; then
      exit
    fi
    "$curl_bin" -s --connect-timeout "$timeout" -m "$timeout" "$host_arg:$port" &>/dev/null
    if [ "$?" != 7 ]; then
      printf "%b\n" "${col_green}+${col_end} $port"
    fi
  done
}
function curl_sweep(){ # check curl -v to test against "No route to host" for the offline and "Connection refused" for the online.
  printf "%b\n" "[${col_green}Curl sweep${col_end}]"
  for last_octet in $(seq 0 254); do
    if [ "$?" == 127 ]; then
      exit
    fi
    timeout=3 # it gives time to the kernel network stuff
    curl_command=$(curl -v --connect-timeout "$timeout" -m "$timeout" "$host.$last_octet" 2>&1)
    if [ "$(echo "$curl_command" | grep -o "failed: Connection refused")" == "failed: Connection refused" ]; then
      printf "%b\n" "${col_green}+${col_end} $host.$last_octet" 2>/dev/null
    fi
  done
}
function portscan_wget(){
  printf "%b\n" "[${col_green}Wget tcp port scan${col_end}]"
  for port in $(seq 0 65535); do
    if [ "$?" == 127 ]; then
      exit
    fi
    wget_command=$("$wget_bin" --spider -t "$timeout" -T "$timeout" "$host_arg:$port" 2>&1)
    if [ "$(echo "$wget_command" | grep -o "Connection refused")" != "Connection refused" ]; then
      printf "%b\n" "${col_green}+${col_end} $port"
    fi
  done
}
function wget_sweep(){
  printf "%b\n" "[${col_green}Wget sweep${col_end}]"
  for last_octet in $(seq 0 254); do
    if [ "$?" == 127 ]; then
      exit
    fi
    wget_command=$("$wget_bin" --spider "$host.$last_octet" 2>&1)
    if [ "$(echo "$wget_command" | grep -o "Connection refused")" == "Connection refused" ]; then
      printf "%b\n" "${col_green}+${col_end} $host.$last_octet" 2>/dev/null
    fi
  done
}
function portscan_nmap(){
  socket_type="$1"
  if [ "$socket_type" == "tcp" ]; then
    printf "%b\n" "[${col_green}Nmap tcp port scan${col_end}]"
    "$nmap_bin" "$host_arg" --min-rate=5000 -vvv -sV --open -p-
  elif [ "$socket_type" == "udp" ]; then
    printf "%b\n" "[${col_green}Nmap udp port scan${col_end}]"
    "$nmap_bin" "$host_arg" --min-rate=5000 -vvv -sU -sV --open -p-
  fi
}
function sweep_nmap(){
  printf "%b\n" "[${col_green}Nmap sweep${col_end}]"
  "$nmap_bin" "$host_arg/24" --min-rate=5000 -vvv -sV --open -p-
}
if [ "$2" == "--sweep" ]; then
  ping_sweep
elif [ "$2" == "--tcp-bash" ]; then
  portscan_bash tcp
elif [ "$2" == "--udp-bash" ]; then
  portscan_bash udp
elif [ "$2" == "--tcp-nc" ]; then
  portscan_nc tcp
elif [ "$2" == "--udp-nc" ]; then
  portscan_nc udp
elif [ "$2" == "--tcp-telnet" ]; then
  portscan_telnet
elif [ "$2" == "--tcp-python" ]; then
  portscan_python tcp
elif [ "$2" == "--udp-python" ]; then
  portscan_python udp
elif [ "$2" == "--tcp-curl" ]; then
  portscan_curl
elif [ "$2" == "--sweep-curl" ]; then
  curl_sweep
elif [ "$2" == "--sweep-nmap" ]; then
  sweep_nmap
elif [ "$2" == "--tcp-nmap" ]; then
  portscan_nmap tcp
elif [ "$2" == "--udp-nmap" ]; then
  portscan_nmap udp
elif [ "$2" == "--tcp-wget" ]; then
  portscan_wget
elif [ "$2" == "--sweep-wget" ]; then
  wget_sweep
fi
arp_table
