# Aggregates the LANL authentication log to one line per user and hour.
BEGIN { FS = "," ; OFS = " " }
$2 ~ /^U[0-9]+@(DOM1|C[0-9]+)$/ && $8 == "LogOn" {
    u = $2
    k = u " " int($1 / 3600)
    seen[k] = 1
    if ($9 == "Success") ok[k]++; else fail[k]++
    if ($6 == "NTLM") ntlm[k]++
    if ($6 == "Kerberos") kerb[k]++
    if ($7 == "Interactive" || $7 == "RemoteInteractive" || $7 == "CachedInteractive") inter[k]++
    if (!((u, $5) in pd)) { pd[u, $5] = 1; newd[k]++ }
    if (!((u, $4) in ps)) { ps[u, $4] = 1; news[k]++ }
}
END {
    for (k in seen) print k, ok[k] + 0, fail[k] + 0, ntlm[k] + 0, kerb[k] + 0, inter[k] + 0, newd[k] + 0, news[k] + 0
}
