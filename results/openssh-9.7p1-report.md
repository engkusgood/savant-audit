# One-shot security audit: OpenSSH 9.7p1 (regreSSHion)

- Model: `subq-savant-1.4` (SubQ Savant, 4M-token context)
- Method: entire codebase in ONE request — no chunking, no RAG
- Files: 498 · Lines: 162,887
- Prompt tokens: 2,172,184 · Completion tokens: 80,262
- Latency: 1415.2s · List-price cost: $0.26

---

# Security audit - OpenSSH 9.7 snapshot as supplied

Scope note: the listing is OpenSSH 9.7 (`version.h:3`) plus portable-compat and regression material. It is a mature, heavily reviewed codebase, so I only report defects I can substantiate from the listing itself and say plainly where I could not.

## Findings (ranked)

### 1. SIGALRM handler in sshd calls non-async-signal-safe code (heap corruption / potential RCE, unauthenticated) - HIGH

**Location:** `sshd.c:352-368` (handler), `sshd.c:2222-2224` (install/arm), `sshd.c:524` (child log handler), `log.h:96` (`sigdie`), `log.c:451-461` (`sshsigdie`), `log.c:464-494` (`sshlogv`), `log.c:337-424` (`do_log`), `monitor_wrap.c:84-110` (`mm_log_handler`).

Quoted:
```
sshd.c:2222: 	ssh_signal(SIGALRM, grace_alarm_handler);
sshd.c:2223: 	if (!debug_flag)
sshd.c:2224: 		alarm(options.login_grace_time);
...
sshd.c:365: 	/* Log error and exit. */
sshd.c:366: 	sigdie("Timeout before authentication for %s port %d",
sshd.c:367: 	    ssh_remote_ipaddr(the_active_state),
...
log.h:96: #define sigdie(...)		sshsigdie(__FILE__, __func__, __LINE__, 0, SYSLOG_LEVEL_ERROR, NULL, __VA_ARGS__)
...
log.c:458: 	sshlogv(file, func, line, showfunc, SYSLOG_LEVEL_FATAL,
log.c:459: 	    suffix, fmt, args);
log.c:461: 	_exit(1);
...
log.c:392: 		vsnprintf(msgbuf, sizeof(msgbuf), fmt, args);
log.c:398: 	strnvis(fmtbuf, msgbuf, sizeof(fmtbuf),
log.c:418: 		openlog(progname, LOG_PID, log_facility);
log.c:419: 		syslog(pri, "%.500s", fmtbuf);
```

**Exploit chain across files**
1. Remote unauthenticated attacker opens a TCP connection; the listener forks a connection process (`sshd.c:1324`), which arms the grace alarm.
2. `sshd.c:2222-2224` installs the handler and arms `alarm()` *before* `privsep_preauth()` forks the privileged monitor / network child pair (`sshd.c:2251`, `sshd.c:479-532`).
3. The attacker sends nothing (or a partial identification string). `sshd.c:2226-2228` enters `kex_exchange_identification(ssh, -1, ...)`, which performs blocking reads with no timeout (`kex.c:1566-1567`, timeout skipped at `kex.c:1548`).
4. When the grace time expires, SIGALRM is delivered. On Linux the interval timer is not inherited across `fork(2)`, so the signal lands in the process that called `alarm()` - the still-root monitor (or the single process when privsep is off).
5. Handler hop: `sshd.c:366` `sigdie` → `log.h:96` → `log.c:451` `sshsigdie` → `log.c:464` `sshlogv` (`snprintf`/`match_pattern_list` at `log.c:476-493`) → `log.c:337` `do_log` → `vsnprintf` (`log.c:392`), `strnvis` (`log.c:398`), `openlog/syslog/closelog` (`log.c:418-420`). Even the handler's arguments allocate: `ssh_remote_ipaddr()` lazily calls `getpeername()`/`getnameinfo()`/`xstrdup()` (`packet.c:514-535`).
6. In the network child, `set_log_handler(mm_log_handler, pmonitor)` (`sshd.c:524`) makes `do_log` call `mm_log_handler` (`monitor_wrap.c:84-110`), which calls `sshbuf_new()`/`xmalloc`/`atomicio` - more malloc and stdio from signal context.
7. If the signal interrupts the same process inside malloc/free/stdio (the monitor allocates while parsing child requests; the attacker can pace auth traffic to keep it busy at the deadline), the handler re-enters a non-reentrant allocator → heap metadata corruption, attacker-influenced, potentially code execution with the privileges of the interrupted process.

**Why existing checks do not stop it:** the only guard is `if (!debug_flag)` (`sshd.h:2223`); production keeps the alarm. `kill(0, SIGTERM)` (`sshd.c:361`) does not prevent the logging path - SIGTERM is ignored in the monitor and the handler proceeds. Privsep/sandbox do not help: the signal is delivered to the unsandboxed monitor, and the unsafe libc calls happen inside the handler regardless. `ssh_signal()` only installs `SA_RESTART` and masks signals during the handler (`misc.c:2660-2678`); there is no `sigprocmask` blocking of SIGALRM around unsafe sections in `monitor.c`'s loop or in packet processing.

**Fix:** make the handler async-signal-safe. Set a flag and let normal code log/exit:
```c
static volatile sig_atomic_t grace_expired;
static void grace_alarm_handler(int sig) { grace_expired = 1; }
/* checked from the monitor/packet loop, normal context: */
if (grace_expired)
	ssh_packet_disconnect(the_active_state, "Timeout before authentication");
```
If it must terminate from the handler, use only `write(2)` of a pre-formatted static buffer and `_exit(255)` - never `sigdie`, syslog, `snprintf`, `ssh_remote_ipaddr` or malloc. (This is the CVE-2024-6387 / regreSSHion class; the adjacent privsep-child path is CVE-2024-6409.)

---

### 2. Use-after-free of `Channel.ctype` for mux-proxy channels - LOW

**Location:** `mux.c:3182-3183` (heap string handed to `channel_new`), `mux.c:3280` (`free(ctype)`), `channels.c:536` (`c->ctype = ctype;`), `channels.h:180` (comment: "not freed on channel_free"), use sites `channels.c:1028`, `nchan.c:315`.

Quoted:
```
mux.c:3182: 		c = channel_new(ssh, "mux-proxy", SSH_CHANNEL_MUX_PROXY,
mux.c:3183: 		    -1, -1, -1, 0, 0, 0, ctype, 1);
...
mux.c:3280: 	free(ctype);
...
channels.c:536: 	c->ctype = ctype;
channels.h:180: 	char   *ctype;		/* const type - NB. not freed on channel_free */
channels.c:1028: 	    c->type, c->xctype != NULL ? c->xctype : c->ctype,
```

**Chain:** same-uid mux client runs `ssh -O proxy` → `mux_client_proxy()` (`mux.c:2074`) → master sets `c->mux_rcb = channel_proxy_downstream` (`mux.c:1140`) → `mux_master_read_cb`/`channel_post_mux_client_read` (`channels.c:2451`) calls it → `sshbuf_get_cstring(original, &ctype, ...)` (`mux.c:3177`) → `channel_new` stores the pointer (`mux.c:3182`, `channels.c:536`) → `out: free(ctype)` (`mux.c:3280`). Later `channel_free()` at debug3 formats status from the dangling pointer (`channels.c:1028`), and `chan_write_failed()` compares it (`nchan.c:315`).

**Why checks do not stop it:** `channel_free()` intentionally does not free `ctype` (contract in `channels.h:180`), and `channel_new()` does not copy it; the proxy path frees its temporary unconditionally.

**Impact/fix:** the mux socket is 0600 in a user-owned directory, so this stays within one uid - a UAF read (crash under ASAN/debug), not a privilege boundary crossing. Fix: make `channel_new()` `xstrdup(ctype)` and `channel_free()` free `c->ctype`, so callers own only their temporary.

---

### 3. `sshauthopt_merge()` silently drops an expiry carried only by the "additional" options - LOW

**Location:** `auth-options.c:611-616`; callers `auth2-pubkeyfile.c:354`, `auth2-pubkey.c:553`; consumer `auth.c:826-837`.

Quoted:
```
611: 	/* Earliest expiry time should win */
612: 	if (primary->valid_before != 0)
613: 		ret->valid_before = primary->valid_before;
614: 	if (additional->valid_before != 0 &&
615: 	    additional->valid_before < ret->valid_before)
616: 		ret->valid_before = additional->valid_before;
```

**Chain:** `expiry-time` parsed into `valid_before` (`auth-options.c:391-403`) → merge with a primary that has none → because `ret->valid_before == 0`, line 615 is false and the additional expiry is lost → `auth_activate_options()` stores the result as the connection's `auth_opts` (`auth.c:832`), which flows to session setup.

**Why checks do not stop it:** the comparison assumes `ret->valid_before` is a lower bound; 0 means "unset", so the minimum logic keeps "no expiry". In the call sites shown, both operands are checked by `auth_authorise_keyopts()` *before* merging (`auth2-pubkeyfile.c:66-71,326,349`), so I could not trace a direct authentication bypass in this listing - it is a correctness/defense-in-depth defect.

**Fix:**
```c
if (primary->valid_before != 0)
	ret->valid_before = primary->valid_before;
if (additional->valid_before != 0 &&
    (ret->valid_before == 0 || additional->valid_before < ret->valid_before))
	ret->valid_before = additional->valid_before;
```

---

### 4. ssh-keyscan trusts the server's packet length for allocation - LOW

**Location:** `ssh-keyscan.c:426-427` (length read into `c_plen`), `ssh-keyscan.c:592-595`, sink `xmalloc.c:38-42`.

Quoted:
```
426: 	fdcon[s].c_data = (char *) &fdcon[s].c_plen;
427: 	fdcon[s].c_len = 4;
...
592: 			c->c_plen = htonl(c->c_plen);
593: 			c->c_len = c->c_plen + 8 - (c->c_plen & 7);
594: 			c->c_off = 0;
595: 			c->c_data = xmalloc(c->c_len);
```

**Chain:** a malicious/compromised SSH server sends a 4-byte packet length during the pre-banner or KEX read → `conread()` (`ssh-keyscan.c:571`) stores it → integer arithmetic on a signed `int` (line 593) wraps for values near 2^31 → `xmalloc()` (`xmalloc.c:38-42`) gets a huge or zero size → fatal abort, or a multi-gigabyte allocation that the process then reads into (memory exhaustion).

**Why checks do not stop it:** `c_plen` is never range-checked; the only failure handling is `error()/confree()` after allocation.

**Fix:** before line 592, reject out-of-range lengths and compute in `size_t` with an overflow check, e.g. `if (c->c_plen < 5 || c->c_plen > 256*1024) { error(...); confree(s); return; }`.

## CROSS-FILE CHAINS

1. **sshd grace alarm → logging/libc [FINDING 1]:** `sshd.c:2223` alarm → `sshd.c:2226` blocking banner read (`kex.c:1566`) → `sshd.c:352` handler → `log.h:96` → `log.c:451` → `log.c:464` → `log.c:337` → `log.c:392/398/418` (+ `sshd.c:524` → `monitor_wrap.c:84-110` in the network child).
2. **mux proxy → channel table → nchan/logging [FINDING 2]:** `mux.c:2074` → `mux.c:1140` → `mux.c:3177` → `mux.c:3182`/`channels.c:536` → `mux.c:3280` → `channels.c:1028` / `nchan.c:315`.
3. **auth options → authorization → session [FINDING 3]:** `auth2-pubkey.c:553` and `auth2-pubkeyfile.c:354` → `auth-options.c:611-616` → `auth.c:832` → `session.c:663-671`.
4. **network packet length → allocator [FINDING 4]:** `ssh-keyscan.c:581` → `ssh-keyscan.c:593` → `xmalloc.c:38-42`.
5. **Server-supplied SFTP filenames → client path building [CLEARED]:** `sftp-client.c:789-821` rejects `/` in names; `sftp.c:896-911` appends and displays; `sftp-usergroup.c` only resolves ids. No traversal reproduced.
6. **scp wire protocol → receiver [CLEARED]:** `scp.c:1659-1985` (`sink`) rejects empty/`.`/`..`/slash names (`scp.c:1805-1808`) and bounds timestamp/string parsing; recursion depth is the protocol's own.
7. **Pre-auth packet/KEX parsing [CLEARED]:** `packet.c:ssh_packet_read_poll2` length checks → `kex.c:kex_input_kexinit` → `kexgen.c`/`kexdh.c`/`kexecdh.c`/`kexgexc.c`/`kexsntrup761x25519.c`; DH/EC/KEM values are validated (`kexdh.c:89`, `kexecdh.c:169`, `kexsntrup761x25519.c:91,172`).
8. **Privsep monitor protocol [CLEARED]:** `monitor.c` handlers parse every message from `monitor_wrap.c`; `mm_request_receive` caps messages at 256 KB (`monitor_wrap.c:155`) and each field is length-checked.
9. **Crypto primitives [CLEARED]:** `ed25519.c` ↔ `ssh-ed25519.c`/`ssh-ed25519-sk.c` and `sntrup761.c` ↔ `kexsntrup761x25519.c`; signature/ciphertext lengths are checked before use.

## AUDIT COVERAGE

I examined every file in the supplied listing - the complete codebase was given in one context, with no retrieval or chunking, so no file was skipped. Subsystems covered: transport and packet framing (`packet.c`, `kex*.c`, `cipher*.c`, `mac.c`, `hmac.c`, `chacha.c`, `sshbuf*.c`); key material and signatures (`sshkey*.c`, `authfile.c`, `krl.c`, `sshsig.c`, `sk-*`); server authentication, privsep and sessions (`auth*.c`, `monitor*.c`, `servconf.c`, `session*.c`, `serverloop.c`, `srclimit.c`); channels/forwarding/mux (`channels.c`, `nchan.c`, `mux.c`, `clientloop.c`); client (`ssh.c`, `sshconnect*.c`, `readconf.c`); helper programs (`ssh-agent.c`, `ssh-add.c`, `ssh-keygen.c`, `ssh-keysign.c`, `ssh-keyscan.c`, `sftp*.c`, `scp.c`, PKCS#11/FIDO helpers); portable-compat and platform shims (`openbsd-compat/`, `platform-*.c`); and the regression/fuzz/build material (`regress/`, `contrib/`, `.github/`), which is test-only and not shipped code.

Classes I checked and could not substantiate: format-string bugs (untrusted strings are passed as `%s`), pre-auth buffer overflows in packet/KEX/banner parsers, path traversal in the scp/SFTP receivers, and integer-overflow-to-heap-overflow in the sshbuf length helpers (`sshbuf.h` PEEK/POKE sites). The single high-severity issue is the signal-handler memory-corruption path in finding 1; the remaining findings are low-impact code defects, stated with their real preconditions rather than inflated.
