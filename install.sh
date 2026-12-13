#!/bin/sh
# Install, update, or remove the managed Airlock release on macOS and Linux.
set -eu

repo=https://github.com/Jitheswar/airlock
version=${AIRLOCK_VERSION:-latest}
bin_dir=${AIRLOCK_INSTALL_DIR:-"$HOME/.local/bin"}
data_dir=${XDG_DATA_HOME:-"$HOME/.local/share"}
case "$bin_dir" in /*) ;; *) bin_dir=$PWD/$bin_dir ;; esac
case "$data_dir" in /*) ;; *) data_dir=$PWD/$data_dir ;; esac
case "$bin_dir" in ?*/) bin_dir=${bin_dir%/} ;; esac
case "$data_dir" in ?*/) data_dir=${data_dir%/} ;; esac
base=$data_dir/airlock
install=$base/install
launcher=$base/bin/airlock
entry=$bin_dir/airlock

temporary=
release_stage=
launch_stage=
version_stage=
link_stage=
_ui_cursor_hidden=0
_ui_saved_tty=
_ui_bg_pid=
_ui_lines=0

ESC=$(printf '\033')
NL=$(printf '\nX')
NL=${NL%X}
CR=$(printf '\r')
TAB=$(printf '\t')

ui_init() {
  UI_TTY=0
  UI_INTERACTIVE=0
  UI_COLOR=0
  UI_TRUECOLOR=0
  UI_UNICODE=0
  UI_FAST_SLEEP=0
  UI_COLS=72
  UI_LINES=24

  if [ -t 1 ] && [ "${TERM:-dumb}" != dumb ]; then
    UI_TTY=1
  fi
  if [ "$UI_TTY" = 1 ] && [ -t 0 ]; then
    UI_INTERACTIVE=1
  fi
  if [ "$UI_TTY" = 1 ] && [ -z "${NO_COLOR:-}" ]; then
    UI_COLOR=1
    case "${COLORTERM:-}" in
      *truecolor*|*24bit*) UI_TRUECOLOR=1 ;;
    esac
  fi
  case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
    *[Uu][Tt][Ff]*8*|*[Uu][Tt][Ff]8*) UI_UNICODE=1 ;;
  esac
  if [ "$UI_TTY" = 1 ]; then
    if sleep 0.03 2>/dev/null; then
      UI_FAST_SLEEP=1
    fi
    _sz=$(stty size 2>/dev/null || true)
    case "$_sz" in
      *" "*)
        _r=${_sz%% *}
        _c=${_sz#* }
        case "$_r" in ''|*[!0-9]*) ;; *) [ "$_r" -gt 0 ] && UI_LINES=$_r ;; esac
        case "$_c" in ''|*[!0-9]*) ;; *) [ "$_c" -gt 0 ] && UI_COLS=$_c ;; esac
        ;;
      *)
        case "${COLUMNS:-}" in ''|*[!0-9]*) ;; *) [ "$COLUMNS" -gt 0 ] && UI_COLS=$COLUMNS ;; esac
        ;;
    esac
  fi

  if [ "$UI_COLS" -ge 66 ]; then
    UI_BOX_W=60
  elif [ "$UI_COLS" -ge 44 ]; then
    UI_BOX_W=$((UI_COLS - 4))
  else
    UI_BOX_W=$((UI_COLS - 2))
  fi
  [ "$UI_BOX_W" -ge 36 ] || UI_BOX_W=36
  UI_INNER=$((UI_BOX_W - 4))
  UI_COMPACT=0
  if [ "$UI_COLS" -lt 48 ] || [ "$UI_LINES" -lt 18 ]; then
    UI_COMPACT=1
  fi

  SYNC_ON="${ESC}[?2026h"
  SYNC_OFF="${ESC}[?2026l"

  if [ "$UI_TRUECOLOR" = 1 ]; then
    C_ACCENT="${ESC}[38;2;56;189;248m"
    C_AMBER="${ESC}[38;2;251;191;36m"
    C_OK="${ESC}[38;2;52;211;153m"
    C_ERR="${ESC}[38;2;248;113;113m"
    C_BORDER="${ESC}[38;2;71;85;105m"
    C_TRACK="${ESC}[38;2;51;65;85m"
    C_MUTED="${ESC}[38;2;148;163;184m"
    C_TEXT="${ESC}[38;2;241;245;249m"
    C_SEL_BG="${ESC}[48;2;30;41;59m"
    C_BTN_OK="${ESC}[48;2;52;211;153m${ESC}[38;2;15;23;42m${ESC}[1m"
    C_BTN_WARN="${ESC}[48;2;251;191;36m${ESC}[38;2;15;23;42m${ESC}[1m"
    C_BTN_OFF="${ESC}[48;2;51;65;85m${ESC}[38;2;203;213;225m"
    C_BOLD="${ESC}[1m"
    C_DIM="${ESC}[2m"
    C_RST="${ESC}[0m"
  elif [ "$UI_COLOR" = 1 ]; then
    C_ACCENT="${ESC}[36m"
    C_AMBER="${ESC}[33m"
    C_OK="${ESC}[32m"
    C_ERR="${ESC}[31m"
    C_BORDER="${ESC}[90m"
    C_TRACK="${ESC}[90m"
    C_MUTED="${ESC}[2m"
    C_TEXT=""
    C_SEL_BG="${ESC}[7m"
    C_BTN_OK="${ESC}[7m${ESC}[1m"
    C_BTN_WARN="${ESC}[7m${ESC}[1m"
    C_BTN_OFF="${ESC}[2m"
    C_BOLD="${ESC}[1m"
    C_DIM="${ESC}[2m"
    C_RST="${ESC}[0m"
  else
    C_ACCENT=""
    C_AMBER=""
    C_OK=""
    C_ERR=""
    C_BORDER=""
    C_TRACK=""
    C_MUTED=""
    C_TEXT=""
    C_SEL_BG="${ESC}[7m"
    C_BTN_OK="${ESC}[7m"
    C_BTN_WARN="${ESC}[7m"
    C_BTN_OFF=""
    C_BOLD="${ESC}[1m"
    C_DIM=""
    C_RST="${ESC}[0m"
  fi

  if [ "$UI_UNICODE" = 1 ]; then
    G_TL='╭' G_TR='╮' G_BL='╰' G_BR='╯' G_HZ='─' G_VT='│' G_LT='├' G_RT='┤'
    G_DM='◆' G_OK='✓' G_ERR='✖' G_DOT='●' G_CIRC='○' G_PTR='›'
    G_BF='█' G_BT='░'
  else
    G_TL='+' G_TR='+' G_BL='+' G_BR='+' G_HZ='-' G_VT='|' G_LT='+' G_RT='+'
    G_DM='*' G_OK='+' G_ERR='x' G_DOT='*' G_CIRC='o' G_PTR='>'
    G_BF='#' G_BT='-'
  fi
}

ui_init

ui_hide_cursor() {
  if [ "$UI_TTY" = 1 ] && [ "$_ui_cursor_hidden" = 0 ]; then
    printf '%s[?25l' "$ESC"
    _ui_cursor_hidden=1
  fi
}

ui_show_cursor() {
  if [ "$_ui_cursor_hidden" = 1 ]; then
    printf '%s[?25h%s' "$ESC" "$C_RST"
    _ui_cursor_hidden=0
  fi
}

ui_raw_on() {
  if [ -z "$_ui_saved_tty" ]; then
    _ui_saved_tty=$(stty -g 2>/dev/null || true)
    if [ -n "$_ui_saved_tty" ]; then
      stty -icanon -echo min 1 time 0 2>/dev/null || { _ui_saved_tty=; return 1; }
      return 0
    fi
    return 1
  fi
}

ui_raw_off() {
  if [ -n "${_ui_saved_tty:-}" ]; then
    stty "$_ui_saved_tty" 2>/dev/null || true
    _ui_saved_tty=
  fi
}

cleanup() {
  if [ -n "${_ui_bg_pid:-}" ]; then
    kill "$_ui_bg_pid" 2>/dev/null || true
    wait "$_ui_bg_pid" 2>/dev/null || true
    _ui_bg_pid=
  fi
  ui_raw_off
  if [ "${_ui_cursor_hidden:-0}" = 1 ]; then
    printf '%s[?25h%s\n' "$ESC" "$C_RST"
    _ui_cursor_hidden=0
  fi
  if [ -n "${temporary:-}" ]; then rm -rf "$temporary"; fi
  if [ -n "${release_stage:-}" ]; then rm -f "$release_stage"; fi
  if [ -n "${launch_stage:-}" ]; then rm -f "$launch_stage"; fi
  if [ -n "${version_stage:-}" ]; then rm -f "$version_stage"; fi
  if [ -n "${link_stage:-}" ]; then rm -rf "$link_stage"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Pure POSIX zero-fork string helpers setting global scratch variables.
ui_repeat() {
  _rep_ch=$1
  _rep_n=$2
  _R=
  while [ "$_rep_n" -ge 8 ]; do
    _R="$_R$_rep_ch$_rep_ch$_rep_ch$_rep_ch$_rep_ch$_rep_ch$_rep_ch$_rep_ch"
    _rep_n=$((_rep_n - 8))
  done
  while [ "$_rep_n" -gt 0 ]; do
    _R="$_R$_rep_ch"
    _rep_n=$((_rep_n - 1))
  done
}

ui_clip() {
  _clip_s=$1
  _clip_w=$2
  if [ "${#_clip_s}" -le "$_clip_w" ]; then
    _C=$_clip_s
    return
  fi
  if [ "$_clip_w" -le 3 ]; then
    _C=$(printf '%.*s' "$_clip_w" "$_clip_s")
    return
  fi
  _clip_keep=$((_clip_w - 3))
  _C="$(printf '%.*s' "$_clip_keep" "$_clip_s")..."
}

ui_spinner() {
  if [ "$UI_UNICODE" = 1 ]; then
    case $(($1 % 10)) in
      0) _SPIN='⠋' ;; 1) _SPIN='⠙' ;; 2) _SPIN='⠹' ;; 3) _SPIN='⠸' ;; 4) _SPIN='⠼' ;;
      5) _SPIN='⠴' ;; 6) _SPIN='⠦' ;; 7) _SPIN='⠧' ;; 8) _SPIN='⠇' ;; *) _SPIN='⠏' ;;
    esac
  else
    case $(($1 % 4)) in
      0) _SPIN='|' ;; 1) _SPIN='/' ;; 2) _SPIN='-' ;; *) _SPIN='\' ;;
    esac
  fi
}

ui_bar() {
  _b_pct=$1
  _b_w=$2
  _b_col=$3
  [ "$_b_pct" -ge 0 ] 2>/dev/null || _b_pct=0
  [ "$_b_pct" -le 100 ] 2>/dev/null || _b_pct=100
  if [ "$UI_UNICODE" = 1 ]; then
    _b_units=$((_b_pct * _b_w * 8 / 100))
    _b_full=$((_b_units / 8))
    _b_rem=$((_b_units % 8))
  else
    _b_full=$((_b_pct * _b_w / 100))
    _b_rem=0
  fi
  [ "$_b_full" -le "$_b_w" ] || _b_full=$_b_w

  ui_repeat "$G_BF" "$_b_full"
  _b_fill_str=$_R
  _b_frac_str=
  _b_empty_n=$((_b_w - _b_full))
  if [ "$_b_full" -lt "$_b_w" ] && [ "$_b_rem" -gt 0 ]; then
    case $_b_rem in
      1) _b_frac_str='▏' ;; 2) _b_frac_str='▎' ;; 3) _b_frac_str='▍' ;;
      4) _b_frac_str='▌' ;; 5) _b_frac_str='▋' ;; 6) _b_frac_str='▊' ;;
      *) _b_frac_str='▉' ;;
    esac
    _b_empty_n=$((_b_empty_n - 1))
  fi
  ui_repeat "$G_BT" "$_b_empty_n"
  _b_track_str=$_R
  _BAR="${_b_col}${_b_fill_str}${_b_frac_str}${C_TRACK}${_b_track_str}${C_RST}"
}

ui_format_bytes() {
  _fb_b=$1
  if [ "$_fb_b" -ge 1048576 ]; then
    _fb_mb=$((_fb_b / 1048576))
    _fb_dec=$(( (_fb_b % 1048576) * 10 / 1048576 ))
    _FB="${_fb_mb}.${_fb_dec} MB"
  elif [ "$_fb_b" -ge 1024 ]; then
    _FB="$((_fb_b / 1024)) KB"
  elif [ "$_fb_b" -gt 0 ]; then
    _FB="${_fb_b} B"
  else
    _FB=
  fi
}

ui_frame_begin() {
  _FRAME=$SYNC_ON
  if [ "$_ui_lines" -gt 0 ]; then
    _FRAME="${_FRAME}${ESC}[${_ui_lines}A${CR}"
  fi
  _CUR_LINES=0
  ui_repeat "$G_HZ" "$((UI_BOX_W - 2))"
  _HLINE=$_R
  _FRAME="${_FRAME}${C_BORDER}${G_TL}${_HLINE}${G_TR}${C_RST}${ESC}[K${NL}"
  _CUR_LINES=$((_CUR_LINES + 1))
}

ui_frame_div() {
  _FRAME="${_FRAME}${C_BORDER}${G_LT}${_HLINE}${G_RT}${C_RST}${ESC}[K${NL}"
  _CUR_LINES=$((_CUR_LINES + 1))
}

ui_frame_end() {
  _FRAME="${_FRAME}${C_BORDER}${G_BL}${_HLINE}${G_BR}${C_RST}${ESC}[K${NL}${ESC}[J${SYNC_OFF}"
  _CUR_LINES=$((_CUR_LINES + 1))
  printf '%s' "$_FRAME"
  _ui_lines=$_CUR_LINES
}

ui_row() {
  _row_len=$1
  _row_txt=$2
  _row_pad_n=$((UI_INNER - _row_len))
  [ "$_row_pad_n" -ge 0 ] || _row_pad_n=0
  ui_repeat ' ' "$_row_pad_n"
  _FRAME="${_FRAME}${C_BORDER}${G_VT}${C_RST} ${_row_txt}${_R} ${C_BORDER}${G_VT}${C_RST}${ESC}[K${NL}"
  _CUR_LINES=$((_CUR_LINES + 1))
}

ui_header_row() {
  _hr_col=$1
  _hr_title=$2
  _hr_badge=$3
  _hr_left_len=$((2 + ${#_hr_title}))
  if [ -n "$_hr_badge" ]; then
    _hr_gap=$((UI_INNER - _hr_left_len - ${#_hr_badge}))
    if [ "$_hr_gap" -ge 1 ]; then
      ui_repeat ' ' "$_hr_gap"
      _hr_txt="${_hr_col}${G_DM}${C_RST} ${C_BOLD}${C_TEXT}${_hr_title}${C_RST}${_R}${C_MUTED}${_hr_badge}${C_RST}"
      ui_row "$UI_INNER" "$_hr_txt"
      return
    fi
  fi
  ui_row "$_hr_left_len" "${_hr_col}${G_DM}${C_RST} ${C_BOLD}${C_TEXT}${_hr_title}${C_RST}"
}

ui_kv_row() {
  _kv_k=$1
  _kv_icon=$2
  _kv_v=$3
  _kv_vcol=$4
  _kv_kpad=$((10 - ${#_kv_k}))
  [ "$_kv_kpad" -ge 1 ] || _kv_kpad=1
  ui_repeat ' ' "$_kv_kpad"
  _kv_sp=$_R
  _kv_icon_w=0
  _kv_icon_prefix=
  if [ -n "$_kv_icon" ]; then
    _kv_icon_w=2
    _kv_icon_prefix="$_kv_icon "
  fi
  _kv_max=$((UI_INNER - ${#_kv_k} - _kv_kpad - _kv_icon_w))
  ui_clip "$_kv_v" "$_kv_max"
  _kv_len=$((${#_kv_k} + _kv_kpad + _kv_icon_w + ${#_C}))
  ui_row "$_kv_len" "${C_MUTED}${_kv_k}${C_RST}${_kv_sp}${_kv_vcol}${_kv_icon_prefix}${_C}${C_RST}"
}

heading() {
  if [ "$UI_TTY" = 1 ]; then
    return
  fi
  if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then
    printf '\033[1m%s\033[0m\n' "$1"
  else
    printf '%s\n' "$1"
  fi
}

step() {
  if [ "$UI_TTY" = 1 ]; then
    return
  fi
  printf '  %s\n' "$*"
}

die() {
  ui_raw_off
  if [ "$UI_TTY" = 1 ] && [ -n "${_STG_COUNT:-}" ] && [ "${_STG_ERR:-0}" = 0 ]; then
    _STG_ERR=1
    ui_progress_draw 0
  fi
  ui_show_cursor
  printf 'Airlock installer: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'HELP'
Airlock installer

  sh install.sh                     Open the menu in a terminal
  sh install.sh --menu              Always show the menu
  sh install.sh --install           Install or update without prompting
  sh install.sh --uninstall         Remove the managed installation
  sh install.sh --help              Show this help

  AIRLOCK_VERSION=vX.Y.Z            Install a specific release
  AIRLOCK_VERSION=main              Build from source with Cargo
  AIRLOCK_INSTALL_DIR=/path/to/bin   Choose where to put the command

Uninstall preserves your settings and sessions. Use the same install
directory override, if any, that you used during installation.
HELP
}

installed_version_str() {
  _iv=
  if [ -f "$install/current-version" ]; then
    _iv=$(head -n 1 "$install/current-version")
    case "$_iv" in
      *[!A-Za-z0-9.+-]*|'') _iv=unknown ;;
    esac
  fi
}

menu_plain() {
  heading "Airlock setup"
  step "Command  $entry"
  installed_version_str
  if [ -n "$_iv" ]; then
    if [ "$_iv" = unknown ]; then
      step "Installed version unknown"
    else
      step "Installed  $_iv"
    fi
  fi
  printf '\n'
  step '1) Install or update Airlock'
  step '2) Uninstall Airlock'
  step '3) Exit'
  printf '\n'
  while :; do
    printf 'Choose [1-3]  '
    IFS= read -r choice || exit 0
    case "$choice" in
      1|i|install|update) action=install; return ;;
      2|u|uninstall)
        printf 'Remove managed binaries and keep settings and sessions? [y/N]  '
        IFS= read -r answer || exit 0
        case "$answer" in
          y|Y|yes|YES|Yes) action=uninstall; return ;;
          *) step 'Nothing removed'; exit 0 ;;
        esac ;;
      3|q|quit|exit) exit 0 ;;
      *) step 'Enter 1, 2, or 3.' ;;
    esac
  done
}

ui_read_key() {
  _rk=$(dd bs=1 count=1 2>/dev/null; printf .)
  _rk=${_rk%.}
  if [ -z "$_rk" ]; then
    _KEY=EOF
    return
  fi
  if [ "$_rk" = "$ESC" ]; then
    stty -icanon -echo min 0 time 1 2>/dev/null || true
    _rk2=$(dd bs=1 count=1 2>/dev/null; printf .)
    _rk2=${_rk2%.}
    _rk3=
    if [ -n "$_rk2" ]; then
      _rk3=$(dd bs=1 count=1 2>/dev/null; printf .)
      _rk3=${_rk3%.}
      if [ "$_rk2" = "[" ]; then
        case "$_rk3" in
          [0-9])
            _rk4=$(dd bs=1 count=1 2>/dev/null; printf .)
            ;;
        esac
      fi
    fi
    stty -icanon -echo min 1 time 0 2>/dev/null || true
    case "$_rk2$_rk3" in
      '[A'|'OA') _KEY=UP ;;
      '[B'|'OB') _KEY=DOWN ;;
      '[C'|'OC') _KEY=RIGHT ;;
      '[D'|'OD') _KEY=LEFT ;;
      '') _KEY=ESC ;;
      *) _KEY=OTHER ;;
    esac
    return
  fi
  if [ "$_rk" = "$NL" ] || [ "$_rk" = "$CR" ]; then
    _KEY=ENTER
  elif [ "$_rk" = "$TAB" ]; then
    _KEY=TAB
  else
    _KEY=$_rk
  fi
}

menu_draw() {
  _m_idx=$1
  _m_confirm=$2
  _m_del=$3
  _m_plat=$4
  _m_inst=$5

  ui_frame_begin
  ui_header_row "$C_ACCENT" "Airlock Setup" "$_m_plat"
  ui_frame_div
  ui_kv_row "Command" "" "$entry" "$C_TEXT"
  if [ -n "$_m_inst" ]; then
    if [ "$_m_inst" = unknown ]; then
      ui_kv_row "Status" "$G_DOT" "Installed (version unknown)" "$C_AMBER"
    else
      ui_kv_row "Status" "$G_DOT" "Installed $_m_inst" "$C_OK"
    fi
  else
    ui_kv_row "Status" "$G_CIRC" "Not installed" "$C_MUTED"
  fi
  ui_row 0 ""

  if [ "$_m_confirm" = 0 ]; then
    _mi=0
    while [ "$_mi" -lt 3 ]; do
      case $_mi in
        0) _ml="Install or update Airlock"; _ms="Download verified release & link command" ;;
        1) _ml="Uninstall Airlock"; _ms="Remove binaries, keep settings & sessions" ;;
        *) _ml="Exit"; _ms="Cancel without making changes" ;;
      esac
      _num=$((_mi + 1))
      ui_clip "$_ml" "$((UI_INNER - 5))"
      _ml=$_C
      _lbl="$_num  $_ml"
      if [ "$_mi" = "$_m_idx" ]; then
        _pad_n=$((UI_INNER - 2 - ${#_lbl}))
        [ "$_pad_n" -ge 0 ] || _pad_n=0
        ui_repeat ' ' "$_pad_n"
        ui_row "$UI_INNER" "${C_SEL_BG}${C_ACCENT}${G_PTR} ${C_BOLD}${C_TEXT}${_lbl}${_R}${C_RST}"
      else
        ui_row "$((2 + ${#_lbl}))" "  ${C_MUTED}${_num}${C_RST}  ${C_TEXT}${_ml}${C_RST}"
      fi
      if [ "$UI_COMPACT" = 0 ]; then
        ui_clip "$_ms" "$((UI_INNER - 5))"
        ui_row "$((5 + ${#_C}))" "     ${C_MUTED}${_C}${C_RST}"
      fi
      _mi=$((_mi + 1))
    done
    ui_row 0 ""
    if [ "$UI_COMPACT" = 0 ] && [ "$UI_INNER" -ge 46 ]; then
      if [ "$UI_UNICODE" = 1 ]; then
        ui_row 45 "${C_MUTED}↑/↓ Move · Enter Select · 1-3 Pick · Esc Quit${C_RST}"
      else
        ui_row 49 "${C_MUTED}Up/Down Move - Enter Select - 1-3 Pick - Esc Quit${C_RST}"
      fi
    else
      ui_clip "1-3 / Enter / Esc" "$UI_INNER"
      ui_row "${#_C}" "${C_MUTED}${_C}${C_RST}"
    fi
  else
    _warn_t="Remove managed binaries?"
    ui_row "${#_warn_t}" "${C_AMBER}${C_BOLD}${_warn_t}${C_RST}"
    ui_clip "Managed binaries and command link will be removed." "$UI_INNER"
    ui_row "${#_C}" "${C_TEXT}${_C}${C_RST}"
    ui_clip "Settings, credentials, and sessions will be kept." "$UI_INNER"
    ui_row "${#_C}" "${C_OK}${_C}${C_RST}"
    ui_row 0 ""
    _b_keep="[ Keep Airlock ]"
    _b_rem="[ Remove binaries ]"
    if [ "$_m_del" = 0 ]; then
      _b_str="${C_BTN_OK} ${_b_keep} ${C_RST}   ${C_BTN_OFF} ${_b_rem} ${C_RST}"
    else
      _b_str="${C_BTN_OFF} ${_b_keep} ${C_RST}   ${C_BTN_WARN} ${_b_rem} ${C_RST}"
    fi
    _blen=$((7 + ${#_b_keep} + ${#_b_rem}))
    if [ "$_blen" -le "$UI_INNER" ]; then
      ui_row "$_blen" "$_b_str"
    else
      if [ "$_m_del" = 0 ]; then
        ui_row 24 "${C_BTN_OK} Keep [N] ${C_RST}  ${C_BTN_OFF} Remove [y] ${C_RST}"
      else
        ui_row 24 "${C_BTN_OFF} Keep [n] ${C_RST}  ${C_BTN_WARN} Remove [Y] ${C_RST}"
      fi
    fi
    ui_row 0 ""
    if [ "$UI_COMPACT" = 0 ] && [ "$UI_INNER" -ge 44 ]; then
      if [ "$UI_UNICODE" = 1 ]; then
        ui_row 43 "${C_MUTED}←/→ Choose · Enter Confirm · y/n · Esc Back${C_RST}"
      else
        ui_row 47 "${C_MUTED}Left/Right Choose - Enter Confirm - y/n - Back${C_RST}"
      fi
    else
      ui_clip "y/n / Enter / Esc" "$UI_INNER"
      ui_row "${#_C}" "${C_MUTED}${_C}${C_RST}"
    fi
  fi
  ui_frame_end
}

menu() {
  if [ "$UI_INTERACTIVE" != 1 ] || ! ui_raw_on; then
    menu_plain
    return
  fi

  installed_version_str
  _m_inst=$_iv
  _m_plat=
  case "$(uname -s 2>/dev/null || true):$(uname -m 2>/dev/null || true)" in
    Linux:x86_64|Linux:amd64) _m_plat="linux/x86_64" ;;
    Linux:aarch64|Linux:arm64) _m_plat="linux/aarch64" ;;
    Darwin:x86_64) _m_plat="macos/x86_64" ;;
    Darwin:arm64|Darwin:aarch64) _m_plat="macos/aarch64" ;;
  esac

  _m_idx=0
  _m_confirm=0
  _m_del=0
  _ui_lines=0
  ui_hide_cursor
  menu_draw "$_m_idx" "$_m_confirm" "$_m_del" "$_m_plat" "$_m_inst"

  while :; do
    ui_read_key
    if [ "$_m_confirm" = 0 ]; then
      case "$_KEY" in
        UP|k|K) _m_idx=$(( (_m_idx + 2) % 3 )) ;;
        DOWN|j|J) _m_idx=$(( (_m_idx + 1) % 3 )) ;;
        1|i|I) action=install; break ;;
        2|u|U) _m_idx=1; _m_confirm=1; _m_del=0 ;;
        3|q|Q|ESC|EOF) ui_raw_off; ui_show_cursor; exit 0 ;;
        ENTER)
          case $_m_idx in
            0) action=install; break ;;
            1) _m_confirm=1; _m_del=0 ;;
            2) ui_raw_off; ui_show_cursor; exit 0 ;;
          esac ;;
      esac
    else
      case "$_KEY" in
        LEFT|RIGHT|TAB|h|H|l|L) _m_del=$((1 - _m_del)) ;;
        y|Y) action=uninstall; break ;;
        n|N|ESC) _m_confirm=0 ;;
        q|Q|EOF) ui_raw_off; ui_show_cursor; exit 0 ;;
        ENTER)
          if [ "$_m_del" = 1 ]; then
            action=uninstall
            break
          else
            ui_raw_off
            ui_show_cursor
            printf '  Nothing removed\n'
            exit 0
          fi ;;
      esac
    fi
    menu_draw "$_m_idx" "$_m_confirm" "$_m_del" "$_m_plat" "$_m_inst"
  done

  ui_raw_off
  ui_show_cursor
  # Reuse the already drawn card height cleanly by resetting line counter on mode transition
  # or overwrite smoothly from the current card position.
}

action=install
case "$#:${1:-}" in
  0:)
    if [ "${AIRLOCK_UNINSTALL:-0}" = 1 ]; then
      action=uninstall
    elif [ -t 0 ] && [ -t 1 ]; then
      menu
    fi ;;
  1:--menu) menu ;;
  1:--install|1:--update) action=install ;;
  1:--help|1:-h) usage; exit 0 ;;
  1:--uninstall) action=uninstall ;;
  *) printf 'Usage: sh install.sh [--menu | --install | --uninstall | --help]\n' >&2; exit 2 ;;
esac

# Progress screen engine for install & uninstall
ui_stage_set() {
  _STG_COUNT=$1
  _STG_TITLE=$2
  _STG_BADGE=$3
  _STG_COLOR=$4
  _STG_ACTIVE=0
  _STG_PCT=0
  _STG_DETAIL=
  _STG_ERR=0
  _STG_DONE=0
}

ui_progress_draw() {
  if [ "$UI_TTY" != 1 ]; then
    return
  fi
  _pd_tick=$1
  ui_hide_cursor
  ui_frame_begin
  ui_header_row "$_STG_COLOR" "$_STG_TITLE" "$_STG_BADGE"
  ui_frame_div

  _bar_w=28
  if [ "$UI_INNER" -lt 42 ]; then
    _bar_w=18
  fi
  _bar_col=$_STG_COLOR
  if [ "$_STG_ERR" = 1 ]; then
    _bar_col=$C_ERR
  elif [ "$_STG_DONE" = 1 ]; then
    _bar_col=$C_OK
  fi
  ui_bar "$_STG_PCT" "$_bar_w" "$_bar_col"
  if [ "$_STG_PCT" -lt 10 ]; then
    _pct_str="  ${_STG_PCT}%"
  elif [ "$_STG_PCT" -lt 100 ]; then
    _pct_str=" ${_STG_PCT}%"
  else
    _pct_str="100%"
  fi
  if [ -n "$_STG_DETAIL" ] && [ "$UI_COMPACT" = 0 ]; then
    _det_max=$((UI_INNER - _bar_w - 7))
    if [ "$_det_max" -ge 4 ]; then
      ui_clip "$_STG_DETAIL" "$_det_max"
      _blen=$((_bar_w + 1 + 4 + 2 + ${#_C}))
      ui_row "$_blen" "${_BAR} ${C_BOLD}${C_TEXT}${_pct_str}${C_RST}  ${C_MUTED}${_C}${C_RST}"
    else
      ui_row "$((_bar_w + 5))" "${_BAR} ${C_BOLD}${C_TEXT}${_pct_str}${C_RST}"
    fi
  else
    ui_row "$((_bar_w + 5))" "${_BAR} ${C_BOLD}${C_TEXT}${_pct_str}${C_RST}"
  fi
  ui_row 0 ""

  ui_spinner "$_pd_tick"
  _si=0
  while [ "$_si" -lt "$_STG_COUNT" ]; do
    case $_si in
      0) _sl=$_L0 ;; 1) _sl=$_L1 ;; 2) _sl=$_L2 ;; 3) _sl=$_L3 ;; *) _sl=$_L4 ;;
    esac
    ui_clip "$_sl" "$((UI_INNER - 2))"
    _sl=$_C
    if [ "$_si" -lt "$_STG_ACTIVE" ] || [ "$_STG_DONE" = 1 ]; then
      ui_row "$((2 + ${#_sl}))" "${C_OK}${G_OK}${C_RST} ${_sl}"
    elif [ "$_si" = "$_STG_ACTIVE" ]; then
      if [ "$_STG_ERR" = 1 ]; then
        ui_row "$((2 + ${#_sl}))" "${C_ERR}${G_ERR}${C_RST} ${C_BOLD}${C_ERR}${_sl}${C_RST}"
      else
        ui_row "$((2 + ${#_sl}))" "${_STG_COLOR}${_SPIN}${C_RST} ${C_BOLD}${C_TEXT}${_sl}${C_RST}"
      fi
    else
      ui_row "$((2 + ${#_sl}))" "${C_MUTED}${G_CIRC} ${_sl}${C_RST}"
    fi
    _si=$((_si + 1))
  done

  if [ -n "${_STG_FOOT1:-}" ]; then
    ui_row 0 ""
    if [ -n "${_STG_FOOT1_ICON:-}" ]; then
      ui_clip "$_STG_FOOT1" "$((UI_INNER - 2))"
      ui_row "$((2 + ${#_C}))" "${_STG_FOOT1_COL}${_STG_FOOT1_ICON} ${_C}${C_RST}"
    else
      ui_clip "$_STG_FOOT1" "$UI_INNER"
      ui_row "${#_C}" "${_STG_FOOT1_COL}${_C}${C_RST}"
    fi
  fi
  if [ -n "${_STG_FOOT2:-}" ]; then
    ui_clip "$_STG_FOOT2" "$UI_INNER"
    ui_row "${#_C}" "${C_MUTED}${_C}${C_RST}"
  fi
  if [ -n "${_STG_FOOT3:-}" ]; then
    ui_clip "$_STG_FOOT3" "$UI_INNER"
    ui_row "${#_C}" "${C_MUTED}${_C}${C_RST}"
  fi

  ui_frame_end
}

ui_step_ease() {
  _se_from=$1
  _se_to=$2
  if [ "$UI_TTY" != 1 ]; then
    return
  fi
  if [ "$UI_FAST_SLEEP" != 1 ]; then
    _STG_PCT=$_se_to
    ui_progress_draw 0
    return
  fi
  _se_k=1
  while [ "$_se_k" -le 4 ]; do
    _STG_PCT=$((_se_from + (_se_to - _se_from) * _se_k / 4))
    ui_progress_draw "$_se_k"
    if [ "$_se_k" -lt 4 ]; then
      sleep 0.03 2>/dev/null || break
    fi
    _se_k=$((_se_k + 1))
  done
  _STG_PCT=$_se_to
}

ui_run_bg() {
  _rb_start=$1
  _rb_end=$2
  _rb_watch=$3
  _rb_errf=$4
  shift 4

  if [ "$UI_TTY" != 1 ]; then
    "$@"
    return $?
  fi

  _STG_PCT=$_rb_start
  _STG_DETAIL=
  ui_progress_draw 0

  ( "$@" ) 2>"$_rb_errf" &
  _ui_bg_pid=$!

  _rb_tick=0
  _rb_cap=$((_rb_end - 2))
  [ "$_rb_cap" -gt "$_rb_start" ] || _rb_cap=$_rb_end

  while kill -0 "$_ui_bg_pid" 2>/dev/null; do
    _rb_tick=$((_rb_tick + 1))
    if [ "$_STG_PCT" -lt "$_rb_cap" ]; then
      if [ $((_rb_tick % 2)) = 0 ]; then
        _rem=$((_rb_cap - _STG_PCT))
        _inc=$(( (_rem + 7) / 8 ))
        [ "$_inc" -ge 1 ] || _inc=1
        _STG_PCT=$((_STG_PCT + _inc))
      fi
    fi
    if [ -n "$_rb_watch" ] && [ $((_rb_tick % 4)) = 0 ] && [ -f "$_rb_watch" ]; then
      _bytes=$(wc -c < "$_rb_watch" 2>/dev/null || printf '0')
      case "$_bytes" in ''|*[!0-9]*) _bytes=0 ;; esac
      ui_format_bytes "$_bytes"
      _STG_DETAIL=$_FB
    fi
    ui_progress_draw "$_rb_tick"
    if [ "$UI_FAST_SLEEP" = 1 ]; then
      sleep 0.06 2>/dev/null || sleep 1
    else
      sleep 1
    fi
  done

  _rb_rc=0
  wait "$_ui_bg_pid" || _rb_rc=$?
  _ui_bg_pid=

  if [ "$_rb_rc" -ne 0 ]; then
    _STG_ERR=1
    ui_progress_draw "$_rb_tick"
    ui_show_cursor
    if [ -s "$_rb_errf" ]; then
      cat "$_rb_errf" >&2
    fi
    return "$_rb_rc"
  fi

  if [ -n "$_rb_watch" ] && [ -f "$_rb_watch" ]; then
    _bytes=$(wc -c < "$_rb_watch" 2>/dev/null || printf '0')
    case "$_bytes" in ''|*[!0-9]*) _bytes=0 ;; esac
    ui_format_bytes "$_bytes"
    _STG_DETAIL=$_FB
  fi
  ui_step_ease "$_STG_PCT" "$_rb_end"
  return 0
}

managed_entry() {
  [ -L "$entry" ] || return 1
  destination=$(readlink "$entry") || return 1
  case "$destination" in "$launcher"|"$install"/releases/*/airlock) return 0 ;; *) return 1 ;; esac
}

if [ "$action" = uninstall ]; then
  heading "Airlock uninstall"
  _L0="Inspect managed installation"
  _L1="Remove command entry"
  _L2="Remove managed binaries"
  _L3="Preserve settings and sessions"
  _L4=
  _STG_FOOT1=
  _STG_FOOT1_ICON=
  _STG_FOOT2=
  _STG_FOOT3=
  _STG_FOOT1_COL=$C_OK
  ui_stage_set 4 "Airlock Uninstall" "cleanup" "$C_AMBER"

  _STG_ACTIVE=0
  ui_step_ease 0 25

  _STG_ACTIVE=1
  _removed_any=0
  if managed_entry; then
    rm -f "$entry"
    _removed_any=1
    step "Removed $entry"
  fi
  ui_step_ease 25 55

  _STG_ACTIVE=2
  if [ -e "$launcher" ] || [ -d "$install" ]; then
    rm -f "$launcher"
    rm -rf "$install"
    rmdir "$base/bin" 2>/dev/null || true
    rmdir "$base" 2>/dev/null || true
    _removed_any=1
    step "Removed managed binaries"
  else
    step "No managed binaries found"
  fi
  ui_step_ease 55 85

  _STG_ACTIVE=3
  ui_step_ease 85 100
  _STG_DONE=1
  if [ "$_removed_any" = 1 ]; then
    _STG_FOOT1_ICON=$G_OK
    _STG_FOOT1="Removed managed binaries"
  else
    _STG_FOOT1_ICON=$G_CIRC
    _STG_FOOT1="No managed binaries found"
    _STG_FOOT1_COL=$C_MUTED
  fi
  _STG_FOOT2="Settings and sessions kept"
  ui_progress_draw 0
  ui_show_cursor
  step "Settings and sessions kept"
  exit 0
fi

if [ -e "$entry" ] || [ -L "$entry" ]; then
  managed_entry || die "another executable uses $entry. Choose AIRLOCK_INSTALL_DIR or move that executable."
fi

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=macos ;;
  *) die "unsupported operating system. On Windows use install.ps1." ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=x86_64 ;;
  aarch64|arm64) arch=aarch64 ;;
  *) die "unsupported architecture ($(uname -m))" ;;
esac

download() {
  case "$1" in https://*) ;; *) die "download URL must use HTTPS" ;; esac
  if command -v curl >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 -fsSL -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget_help=$(wget --help 2>&1 || true)
    set -- "$1" "$2"
    _url=$1
    _out=$2
    set --
    case "$wget_help" in *--https-only*) set -- "$@" --https-only ;; esac
    case "$wget_help" in *--secure-protocol*) set -- "$@" --secure-protocol=TLSv1_2 ;; esac
    wget "$@" -q -O "$_out" "$_url"
  else
    die "curl or wget is required"
  fi
}

valid_version() {
  case "$1" in
    v[0-9]*) ;;
    *) return 1 ;;
  esac
  case "$1" in *[!A-Za-z0-9.+-]*) return 1 ;; esac
}

temporary=$(mktemp -d)
staged=$temporary/airlock
step_err=$temporary/step.err

heading "Installing Airlock"
_L0="Resolve release"
_L1="Download package"
_L2="Verify SHA-256 & extract"
_L3="Smoke check binary"
_L4="Activate launcher & command"
if [ "$version" = "main" ]; then
  _L0="Check Rust toolchain"
  _L1="Download & build from source"
  _L2="Prepare built binary"
fi
_STG_FOOT1=
_STG_FOOT1_ICON=
_STG_FOOT2=
_STG_FOOT3=
_STG_FOOT1_COL=$C_OK
ui_stage_set 5 "Airlock Install" "$os/$arch" "$C_ACCENT"

_STG_ACTIVE=0
if [ "$version" = "latest" ]; then
  step "Finding the latest release"
  ui_run_bg 2 15 "$temporary/release.json" "$step_err" \
    download https://api.github.com/repos/Jitheswar/airlock/releases/latest "$temporary/release.json" \
    || die "could not fetch the latest published release. Retry or build from source with AIRLOCK_VERSION=main sh install.sh."
  version=$(grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' "$temporary/release.json" | head -n 1 | sed 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')
  valid_version "$version" || die 'invalid latest release metadata'
else
  ui_step_ease 0 15
fi

if [ "$version" != "main" ]; then
  _STG_BADGE="$version  $os/$arch"
fi

_STG_ACTIVE=1
if [ "$version" = "main" ]; then
  command -v cargo >/dev/null 2>&1 || die "Rust and Cargo are required to build from source"
  step 'Building from source'
  build_main() {
    download "$repo/archive/refs/heads/main.tar.gz" "$temporary/source.tar.gz"
    mkdir -p "$temporary/source"
    tar -xzf "$temporary/source.tar.gz" -C "$temporary/source" --strip-components=1
    (cd "$temporary/source" && cargo build --release --locked --target-dir target)
    cp "$temporary/source/target/release/airlock" "$staged"
  }
  ui_run_bg 15 62 "$temporary/source.tar.gz" "$step_err" build_main || die "source build failed"
  version=v$("$staged" --version | awk '$1 == "airlock" && NF == 2 { print $2 }')
  _STG_BADGE="$version  $os/$arch"
  _STG_ACTIVE=2
  ui_step_ease 62 78
else
  valid_version "$version" || die "invalid release version '$version'"
  asset=airlock-$os-$arch.tar.gz
  release=$repo/releases/download/$version
  step "Downloading $version for $os/$arch"
  ui_run_bg 15 62 "$temporary/$asset" "$step_err" download "$release/$asset" "$temporary/$asset" \
    || die "download failed for $asset. Use AIRLOCK_VERSION=main to build from source."

  _STG_ACTIVE=2
  _STG_DETAIL="SHA-256"
  ui_run_bg 62 72 "" "$step_err" download "$release/SHA256SUMS" "$temporary/SHA256SUMS" \
    || die "could not download SHA256SUMS"
  expected=$(tr -d '\r' < "$temporary/SHA256SUMS" | awk -v asset="$asset" '$2 == asset || $2 == "*" asset { print tolower($1) }')
  case "$expected" in *[!a-f0-9]*) die "invalid checksum for $asset" ;; esac
  [ "${#expected}" -eq 64 ] || die "missing or invalid checksum for $asset"
  if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$temporary/$asset" | awk '{print $1}')
  elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "$temporary/$asset" | awk '{print $1}')
  else
    die "sha256sum or shasum is required"
  fi
  step "Verifying the download"
  [ "$actual" = "$expected" ] || die "SHA-256 mismatch for $asset"
  tar -xOzf "$temporary/$asset" -- airlock > "$staged"
  ui_step_ease 72 78
fi

_STG_ACTIVE=3
_STG_DETAIL=
valid_version "$version" || die "could not determine the built version"
chmod 755 "$staged"
smoke=$("$staged" --version) || die "downloaded executable failed its version check"
[ "$smoke" = "airlock ${version#v}" ] || die "expected airlock ${version#v}; got '$smoke'"
ui_step_ease 78 90

_STG_ACTIVE=4
release_dir=$install/releases/$version
mkdir -p "$release_dir" "$base/bin" "$bin_dir"
release_stage=$(mktemp "$release_dir/.binary.XXXXXX")
cp "$staged" "$release_stage"
chmod 755 "$release_stage"
mv -f "$release_stage" "$release_dir/airlock"
launch_stage=$(mktemp "$base/bin/.launcher.XXXXXX")
cat > "$launch_stage" <<'LAUNCHER'
#!/bin/sh
set -eu
launcher=$0
remaining=40
while [ -L "$launcher" ]; do
  [ "$remaining" -gt 0 ] || { printf 'Airlock launcher has a symlink loop.\n' >&2; exit 1; }
  link=$(readlink "$launcher")
  case "$launcher" in */*) dir=${launcher%/*} ;; *) dir=. ;; esac
  case "$link" in /*) launcher=$link ;; *) launcher=$dir/$link ;; esac
  remaining=$((remaining - 1))
done
case "$launcher" in */*) dir=${launcher%/*} ;; *) dir=. ;; esac
install=$dir/../install
IFS= read -r version < "$install/current-version" || [ -n "${version:-}" ]
case "$version" in ""|.|..|*[!A-Za-z0-9._+-]*) printf 'Invalid Airlock version file.\n' >&2; exit 1 ;; esac
exec "$install/releases/$version/airlock" "$@"
LAUNCHER
chmod 755 "$launch_stage"
mv -f "$launch_stage" "$launcher"
version_stage=$(mktemp "$install/.version.XXXXXX")
printf '%s\n' "$version" > "$version_stage"
mv -f "$version_stage" "$install/current-version"
if [ -L "$entry" ]; then
  [ "$(readlink "$entry")" = "$launcher" ] || {
    link_stage=$(mktemp -d "$bin_dir/.airlock-link.XXXXXX")
    ln -s "$launcher" "$link_stage/airlock"
    mv -f "$link_stage/airlock" "$entry"
    rmdir "$link_stage"
  }
else
  ln -s "$launcher" "$entry"
fi
ui_step_ease 90 100
_STG_DONE=1
_STG_FOOT1_ICON=$G_OK
_STG_FOOT1="Installed Airlock ${version#v}"
_STG_FOOT2="Command  $entry"
case ":$PATH:" in
  *":$bin_dir:"*) _STG_FOOT3="Run airlock to get started" ;;
  *) _STG_FOOT3="Add $bin_dir to PATH to run airlock by name" ;;
esac
ui_progress_draw 0
ui_show_cursor

step "Installed Airlock ${version#v} at $entry"
case ":$PATH:" in
  *":$bin_dir:"*) step "Run airlock to get started" ;;
  *) step "Run $entry to get started"
     step "Add $bin_dir to PATH to run airlock by name" ;;
esac
