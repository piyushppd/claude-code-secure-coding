# audit-log.jq - turns one Claude Code hook input into one audit record (see audit-log.sh).
# Field names follow the Elastic Common Schema (ECS); "claude_code" holds what ECS has no field for.
# File contents, tool output and prompts are never recorded. Everything else goes through redact first.

def sensitive: "(?:passw(?:or)?d|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|account[_-]?key|private[_-]?key|credential|signature)[a-z0-9_.-]{0,40}";
def value: "(?:\"(?:[^\"\\\\]|\\\\.)*\"?|'[^']*'?|[^\\s\"'&;|]+)";

def redact:
  .[0:20000]
  # Private keys, also when the end is cut off.
  | gsub("-----BEGIN [A-Z ]*PRIVATE KEY[^-]*-----[\\s\\S]*?(?:-----END [A-Z ]*PRIVATE KEY[^-]*-----|\\z)"; "[REDACTED]")
  # What cat > FILE or tee writes from a here-document is file content, like the content of a Write call. Text piped to a
  # program (cat <<EOF | bash) stays, because it is what ran.
  | gsub("(?<head>\\b(?:tee\\b[^\\n]*|cat\\b[^\\n]*>[^\\n]*|cat\\b[^\\n]*(?=<<[^\\n]*>))<<-?[ ]*[\"']?(?<tag>\\w+)[\"']?[^\\n]*)\\n[\\s\\S]*?(?:\\n[ \\t]*\\k<tag>(?=\\s|\\z)|\\z)"; "\(.head)\n[CONTENT NOT LOGGED]")
  # Headers that carry credentials, up to the end of the quoted string.
  | gsub("(?<k>\\b(?:proxy-)?authorization|\\b(?:set-)?cookie|\\bx-api-key|\\bprivate-token)(?<s>[\"']?\\s*[:=]\\s*[\"']?)[^\"'\\n]+"; "\(.k)\(.s)[REDACTED]"; "i")
  | gsub("\\b(?<k>bearer|basic)\\s+[a-z0-9._~+/=-]{8,}"; "\(.k) [REDACTED]"; "i")
  # Well-known token formats.
  | gsub("\\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[a-z]_[A-Za-z0-9]{20,}|github_pat_\\w{20,}|glpat-[\\w-]{16,}|sk-[\\w-]{16,}|[sr]k_(?:live|test)_\\w{10,}|xox[a-z]-[\\w-]{10,}|xapp-[\\w-]{10,}|AIza[\\w-]{30,}|npm_[A-Za-z0-9]{20,}|pypi-[\\w-]{20,}|hf_[A-Za-z0-9]{20,}|sq[a-z]_[0-9a-f]{40}|eyJ[\\w-]{8,}\\.[\\w-]+(?:\\.[\\w-]*)?)"; "[REDACTED]")
  # user:password@ in URLs.
  | gsub("://[^/\\s\"'@]*(?::[^\\s\"'@]*)?@"; "://[REDACTED]@")
  # name=value, name: value, --name value, for names that say secret.
  | gsub("(?<k>" + sensitive + "[\"']?\\s*[=:]\\s*)" + value; "\(.k)[REDACTED]"; "i")
  | gsub("(?<k>(?:^|\\s)--?[a-z0-9-]{0,40}" + sensitive + "\\s+)(?!-)" + value; "\(.k)[REDACTED]"; "i")
  | gsub("(?<k>\\bset\\s+[^\\s]{0,80}?" + sensitive + "\\s+)" + value; "\(.k)[REDACTED]"; "i")
  | gsub("(?<k>[?&](?:sig|key|code|auth)=)[^&\\s\"']+"; "\(.k)[REDACTED]"; "i")
  # Short options and pipes that carry a password.
  | gsub("(?<k>\\bcurl\\b[^|;&\\n]*?\\s(?:-[a-zA-Z]*u|--user)[ =]*)" + value; "\(.k)[REDACTED]")
  | gsub("(?<k>\\b(?:mysql|mysqldump|mysqladmin|mariadb|sshpass|docker login|podman login|az login)\\b[^|;&\\n]*?\\s-p[ ]*)" + value; "\(.k)[REDACTED]")
  | gsub("(?<k>\\bConvertTo-SecureString\\s+(?:-String\\s+)?)" + value; "\(.k)[REDACTED]"; "i")
  | gsub("(?<k>\\b(?:echo|printf|Write-Output)\\s+)[^|\\n]+(?=\\|[^|]*(?:--password-stdin|--with-token|\\bchpasswd\\b))"; "\(.k)[REDACTED] "; "i")
  # Personal data: NRIC/FIN, and the name part of e-mail addresses (the domain shows where data went).
  | gsub("\\b[STFGM][0-9]{7}[A-Z]\\b"; "[NRIC]"; "i")
  | gsub("\\b(?!git@)[a-z0-9._%+-]{1,64}@(?=[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.[a-z]{2,24}\\b)"; "[REDACTED]@"; "i");

def clean(n): if . == null then null else tostring | redact | if length > n then .[0:n] + " [CUT]" else . end end;
def compact: with_entries(if (.value | type) == "object" then .value |= compact else . end | select(.value != null and .value != {}));

.hook_event_name as $hook | (.tool_input // {}) as $in | (.tool_name // null) as $tool
| (if $event != "" then $event else
    {SessionStart: "session-start", SessionEnd: "session-end", PreToolUse: "tool-request", PostToolUse: "tool-result",
     PostToolUseFailure: "tool-result", PermissionDenied: "tool-denied"}[$hook // ""] // "unknown" end) as $action
| (["WebFetch", "WebSearch"] | index($tool) != null) as $web
| {
    "@timestamp": (now | (floor | strftime("%Y-%m-%dT%H:%M:%S")) + "." + ((. * 1000 | floor) % 1000 | tostring | ("00" + .)[-3:]) + "Z"),
    ecs: {version: "8.17"},
    event: {
      kind: "event", module: "secure-coding", action: $action,
      outcome: (if $action == "tool-blocked" or $action == "tool-denied" or $hook == "PostToolUseFailure" then "failure"
                elif $action == "tool-result" or $action == "commit-allowed" then "success" else null end),
      provider: (if $by != "" then $by else null end),
      reason: ((if $reason != "" then $reason else .reason end) | clean(400))
    },
    user: {name: $user}, host: {hostname: $host},
    process: {command_line: ($in.command | clean(1500)), working_directory: (.cwd | clean(300))},
    file: {path: (($in.file_path // $in.notebook_path // (if $web then null else $in.path end)) | clean(300))},
    url: {full: ((if $web then $in.url else null end) | clean(500))},
    claude_code: {
      session_id, tool: $tool, tool_use_id, agent_id, agent_type, permission_mode, model: (.model | if type == "object" then .id else . end),
      source: (if $hook == "SessionStart" then .source else null end), plugin_version: (if $hook == "SessionStart" then $version else null end),
      query: ((if $tool == "WebSearch" then $in.query else null end) | clean(300)),
      # Where web search results came from (GA-17: provenance of web content).
      result_urls: (if $tool == "WebSearch" and $action == "tool-result"
        then ([.tool_response | .. | objects | .url? | strings | clean(200)] | unique | .[0:10] | if . == [] then null else . end) else null end),
      skill: ((if $tool == "Skill" then $in.skill else null end) | clean(100)), subagent: ($in.subagent_type | clean(100)),
      # For other tools, such as MCP tools, the names of its inputs but not their values.
      input_names: (if $action == "tool-request" and ($tool // "" | test("^(Bash|PowerShell|Monitor|Read|Grep|Glob|Edit|Write|MultiEdit|NotebookEdit|WebFetch|WebSearch|Skill|Agent|Task)?$") | not) then ($in | if type == "object" then keys[0:20] | map(clean(60)) else null end) else null end)
    }
  }
| compact
# One write of up to 4096 bytes reaches the file in one piece, so records of parallel hooks do not mix.
| if (tojson | utf8bytelength) > 3900 then
    (if .process.command_line then .process.command_line |= .[0:300] + " [CUT]" else . end) | del(.claude_code.result_urls, .claude_code.input_names)
  else . end
