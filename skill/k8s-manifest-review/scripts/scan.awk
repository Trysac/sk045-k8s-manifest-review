# Lite scan of rendered Kubernetes YAML for rules R01-R05.
# Usage: awk -v file=NAME -f scan.awk manifest.yaml
# Works line by line on plain block-style YAML; flow-style mappings are
# recognised only for resources and securityContext on a single line.

function ind(s,   t) { t = s; sub(/[^ ].*$/, "", t); return length(t) }

function add(line, rule, sev, msg) {
  nf++; fl[nf] = line; fr[nf] = rule; fs[nf] = sev; fm[nf] = msg
}

function endcont() {
  if (!cstart) return
  if (!(rcpu && rmem)) add(cstart, "SK045-R01", "medium", "container " cname " has no resources.requests for cpu and memory")
  if (!lmem) add(cstart, "SK045-R01", "medium", "container " cname " has no resources.limits.memory")
  if (grp == "containers" && kind != "Job" && kind != "CronJob") {
    if (!rprobe) add(cstart, "SK045-R02", "medium", "container " cname " has no readinessProbe")
    if (!lprobe) add(cstart, "SK045-R02", "medium", "container " cname " has no livenessProbe")
  }
  ncont++; cl[ncont] = cstart; cn[ncont] = cname; cr[ncont] = cnonroot
  if (!cpriv) add(cstart, "SK045-R04", "high", "container " cname " does not set allowPrivilegeEscalation: false")
  if (!cro) add(cstart, "SK045-R05", "low", "container " cname " does not set readOnlyRootFilesystem: true")
  cstart = 0
}

function enddoc(   i) {
  endcont()
  for (i = 1; i <= ncont; i++)
    if (!cr[i] && !podroot) add(cl[i], "SK045-R03", "high", "container " cn[i] " does not set runAsNonRoot: true")
  # stable order: by line, then rule
  for (i = 1; i <= nf; i++) key[i] = sprintf("%08d %s %04d", fl[i], fr[i], i)
  n = nf
  for (i = 2; i <= n; i++) {
    k = key[i]; j = i - 1
    while (j >= 1 && key[j] > k) { key[j + 1] = key[j]; j-- }
    key[j + 1] = k
  }
  for (i = 1; i <= n; i++) {
    split(key[i], p, " "); id = p[3] + 0
    printf "%s:%d: %s [%s] %s\n", file, fl[id], fr[id], fs[id], fm[id]
    total++
  }
  nf = 0; ncont = 0; podroot = 0; incont = 0; kind = ""
}

function scanline(s, n,   t) {
  if (n <= sectind) sect = ""
  if (s ~ /^name:/) { cname = s; sub(/^name:[ ]*/, "", cname); gsub(/["']/, "", cname) }
  if (s ~ /requests:/) { sect = "requests"; sectind = n; if (s ~ /cpu/ && s ~ /memory/) { rcpu = 1; rmem = 1 } }
  if (s ~ /limits:/) { sect = "limits"; sectind = n; if (s ~ /memory/) lmem = 1 }
  if (s ~ /^cpu:/ && sect == "requests") rcpu = 1
  if (s ~ /^memory:/ && sect == "requests") rmem = 1
  if (s ~ /^memory:/ && sect == "limits") lmem = 1
  if (s ~ /readinessProbe:/) rprobe = 1
  if (s ~ /livenessProbe:/) lprobe = 1
  if (s ~ /runAsNonRoot:[ ]*true/) cnonroot = 1
  if (s ~ /allowPrivilegeEscalation:[ ]*false/) cpriv = 1
  if (s ~ /readOnlyRootFilesystem:[ ]*true/) cro = 1
}

BEGIN { nf = 0; ncont = 0; total = 0; sectind = -1 }

/^---([ ]|$)/ { enddoc(); next }
/^[ ]*(#.*)?$/ { next }

{
  n = ind($0)
  line = $0; sub(/^[ ]*/, "", line); sub(/[ ]+#.*$/, "", line)
  if (n == 0 && line ~ /^kind:/) { kind = line; sub(/^kind:[ ]*/, "", kind) }
  if (incont && n <= contind) { endcont(); incont = 0 }
  if (!incont) {
    if (line ~ /^(initContainers|containers):$/) {
      incont = 1; contind = n; itemind = -1; grp = line; sub(/:$/, "", grp)
      next
    }
    if (line ~ /^runAsNonRoot:[ ]*true/) podroot = 1
    next
  }
  if (itemind < 0 && line ~ /^- /) itemind = n
  if (n == itemind && line ~ /^- /) {
    endcont()
    cstart = NR; cname = "?"; rcpu = rmem = lmem = rprobe = lprobe = cnonroot = cpriv = cro = 0
    sect = ""; sectind = -1
    line = substr(line, 3); sub(/^[ ]*/, "", line)
    scanline(line, n + 2)
    next
  }
  scanline(line, n)
}

END { enddoc(); if (total > 0) exit 1 }
