#!/bin/bash
set -e

usage() {
  echo "Usage: $0 <name> [seed] [--iter N] [--final-out FILE]"
  exit 1
}

name=""
seed=1
iterations=1
final_out=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iter)      iterations=$2; shift 2 ;;
    --final-out) final_out=$2; export LOG_NAME=$2; shift 2 ;;
    -*)          usage ;;
    *)
      if   [ -z "$name" ];          then name=$1
      elif [[ "$1" =~ ^[0-9]+$ ]]; then seed=$1
      fi
      shift ;;
  esac
done

[ -z "$name" ]      && usage
[ -z "$final_out" ] && final_out="${name}_results.txt"

mkdir -p "$final_out"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

CONTROLLERS=("flow-ecmp.py" "flow-pecmp.py" "pedl-controller.py")
LABELS=("ecmp" "p-ecmp" "pedl")
MODES=("heavytail")

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

# run test
run_test() {
  local controller=$1 id=$2 mode=$3

  echo ""
  echo "=== [$controller] mode=$mode id=$id ==="

  sudo pkill -9 -f server_listen-3 2>/dev/null || true
  sudo pkill -9 -f iperf3          2>/dev/null || true
  sudo mn -c > /dev/null 2>&1

  export RYU_RUN_ID="$id"
  ryu-manager "$script_dir/$controller" > /tmp/ryu_${id}.log 2>&1 &
  local ryu_pid=$!
  sleep 3

  cd "$script_dir"
  sudo python3 traffic-3.py --id "$id" --mode "$mode" --seed "$seed"

  kill $ryu_pid 2>/dev/null || true
  wait $ryu_pid 2>/dev/null || true

  sleep 5
}

# get stats from sanitize-3.py output
tcp_bytes()    { grep -A2 "TCP STATISTICS" "$1" | grep "Total Bytes"      | grep -oE '[0-9,]+' | tr -d ',' | head -1; }
tcp_bps()      { grep -A2 "TCP STATISTICS" "$1" | grep "Average Bandwidth" | grep -oE '[0-9]+\.[0-9]+' | head -1; }
udp_bytes()    { grep -A5 "UDP STATISTICS" "$1" | grep "Total Bytes"       | grep -oE '[0-9,]+' | tr -d ',' | head -1; }
udp_bps()      { grep -A5 "UDP STATISTICS" "$1" | grep "Average Bandwidth"  | grep -oE '[0-9]+\.[0-9]+' | head -1; }
udp_jitter()   { grep "Average Jitter"        "$1" | grep -oE '[0-9]+\.[0-9]+' | head -1; }
udp_lost()     { grep "Total Lost Datagrams"  "$1" | grep -oE '[0-9,]+'         | tr -d ',' | head -1; }
udp_loss_pct() { grep "Total Percent Loss"    "$1" | grep -oE '[0-9]+\.[0-9]+' | head -1; }

# extract from a {id}_controller_stats.txt file
# file has 4 "Avg Utilization" lines (edge p3, edge p4, core p3, core p4)
# and 2 "Jain Index" lines (edge, core) in that order
ctrl_edge_p3_util() { grep "Avg Utilization" "$1" | sed -n '1p' | grep -oE '[0-9]+\.[0-9]+' || true; }
ctrl_edge_p4_util() { grep "Avg Utilization" "$1" | sed -n '2p' | grep -oE '[0-9]+\.[0-9]+' || true; }
ctrl_edge_jain()    { grep "Jain Index"       "$1" | sed -n '1p' | grep -oE '[0-9]+\.[0-9]+' || true; }
ctrl_core_p3_util() { grep "Avg Utilization" "$1" | sed -n '3p' | grep -oE '[0-9]+\.[0-9]+' || true; }
ctrl_core_p4_util() { grep "Avg Utilization" "$1" | sed -n '4p' | grep -oE '[0-9]+\.[0-9]+' || true; }
ctrl_core_jain()    { grep "Jain Index"       "$1" | sed -n '2p' | grep -oE '[0-9]+\.[0-9]+' || true; }

avg_vals() {
  printf '%s\n' "$@" | awk 'NF && $1~/^[0-9]/ {s+=$1; n++} END {printf "%.2f", (n?s/n:0)}'
}

bytes_to_mb() {
  echo "$1" | awk '{printf "%.2f", $1/1000000}'
}

# iterate through runs
for iter in $(seq 1 "$iterations"); do
  echo ""
  echo "========================================"
  echo " ITERATION $iter / $iterations"
  echo "========================================"
  for ci in "${!CONTROLLERS[@]}"; do
    for mode in "${MODES[@]}"; do
      id="${LABELS[$ci]}-${mode}-${name}-iter${iter}"
      run_test "${CONTROLLERS[$ci]}" "$id" "$mode"
      python3 "$script_dir/sanitize-3.py" "$id" > "$tmpdir/${LABELS[$ci]}_${mode}_${iter}.txt" 2>&1
    done
  done
done

# res
{
echo "======================================================"
echo "  TEST RESULTS : $name"
echo "  Iterations   : $iterations   Seed: $seed"
echo "  Date         : $(date)"
echo "======================================================="

echo ""
echo "------------------------------------------------------------"
echo "  AVERAGE RESULTS (across $iterations iteration(s))"
echo "------------------------------------------------------------"

for ci in "${!CONTROLLERS[@]}"; do
  label="${LABELS[$ci]}"
  for mode in "${MODES[@]}"; do
    echo ""
    echo "  -- $label / $mode --"

    tb=(); bw=(); ub=(); ubw=(); jit=(); lost=(); loss=()
    for iter in $(seq 1 "$iterations"); do
      f="$tmpdir/${label}_${mode}_${iter}.txt"
      tb+=(   "$(tcp_bytes    "$f")" )
      bw+=(   "$(tcp_bps      "$f")" )
      ub+=(   "$(udp_bytes    "$f")" )
      ubw+=(  "$(udp_bps      "$f")" )
      jit+=(  "$(udp_jitter   "$f")" )
      lost+=( "$(udp_lost     "$f")" )
      loss+=( "$(udp_loss_pct "$f")" )
    done

    avg_tb=$(avg_vals  "${tb[@]}")
    avg_ub=$(avg_vals  "${ub[@]}")

    echo "  TCP"
    echo "    Avg Total Bytes : $(bytes_to_mb "$avg_tb") MB"
    echo "    Avg Bandwidth   : $(avg_vals "${bw[@]}") Mbps"
    echo "  UDP"
    echo "    Avg Total Bytes : $(bytes_to_mb "$avg_ub") MB"
    echo "    Avg Bandwidth   : $(avg_vals "${ubw[@]}") Mbps"
    echo "    Avg Jitter      : $(avg_vals "${jit[@]}") ms"
    echo "    Avg Lost Pkts   : $(avg_vals "${lost[@]}")"
    echo "    Avg Loss        : $(avg_vals "${loss[@]}")%"
  done
done

echo ""
echo "------------------------------------------------------------"
echo "  CONTROLLER STATS (avg across $iterations iteration(s))"
echo "------------------------------------------------------------"

for ci in "${!CONTROLLERS[@]}"; do
  label="${LABELS[$ci]}"
  for mode in "${MODES[@]}"; do
    echo ""
    echo "  -- $label / $mode --"

    ep3=(); ep4=(); ej=(); cp3=(); cp4=(); cj=()
    for iter in $(seq 1 "$iterations"); do
      id="${label}-${mode}-${name}-iter${iter}"
      f="$LOG_NAME/${id}_controller_stats.txt"
      [ -f "$f" ] || continue
      ep3+=( "$(ctrl_edge_p3_util "$f")" )
      ep4+=( "$(ctrl_edge_p4_util "$f")" )
      ej+=(  "$(ctrl_edge_jain    "$f")" )
      cp3+=( "$(ctrl_core_p3_util "$f")" )
      cp4+=( "$(ctrl_core_p4_util "$f")" )
      cj+=(  "$(ctrl_core_jain    "$f")" )
    done

    echo "  Edge->Agg"
    echo "    Port 3 Avg Util : $(avg_vals "${ep3[@]}")%"
    echo "    Port 4 Avg Util : $(avg_vals "${ep4[@]}")%"
    echo "    Jain Index      : $(avg_vals "${ej[@]}")"
    echo "  Agg->Core"
    echo "    Port 3 Avg Util : $(avg_vals "${cp3[@]}")%"
    echo "    Port 4 Avg Util : $(avg_vals "${cp4[@]}")%"
    echo "    Jain Index      : $(avg_vals "${cj[@]}")"
  done
done

echo ""
echo "------------------------------------------------------------"
echo "  PER-ITERATION DETAIL"
echo "------------------------------------------------------------"

for iter in $(seq 1 "$iterations"); do
  echo ""
  echo "  +-- Iteration $iter -----------------------------------------------"
  for ci in "${!CONTROLLERS[@]}"; do
    label="${LABELS[$ci]}"
    for mode in "${MODES[@]}"; do
      echo "  |"
      echo "  |  -- $label / $mode --"
      sed 's/^/  |  /' "$tmpdir/${label}_${mode}_${iter}.txt"
    done
  done
  echo "  +----------------------------------------------------------"
done

} | tee "$final_out/end_host_stats.txt"

# clean up dirs
echo ""
echo "=== Cleaning up data folders ==="
for iter in $(seq 1 "$iterations"); do
  for ci in "${!CONTROLLERS[@]}"; do
    for mode in "${MODES[@]}"; do
      id="${LABELS[$ci]}-${mode}-${name}-iter${iter}"
      rm -rf "$script_dir/$id"
      echo "  removed $id/"
    done
  done
done

echo ""
echo "=== Results written to: $final_out ==="
echo "=== All tests complete ==="

