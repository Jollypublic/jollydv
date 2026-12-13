// Pure verdict for the session test. `copied` is the remote
// terminal's text after the shell line for time `t` has run. It passes only when the shell printed, each on a line of
// its own, a logind session of the jdv service, a runtime directory under /run/user, the Firefox snap on PATH, and
// `jdv-ff-ok-<t+1>`, which the shell computes, so the pasted command alone never matches.
export function loginReal(copied: string, t: number): boolean {
  const lines = copied.split(/\r?\n/).map((l) => l.trim());
  const want = [/^jdv-ls:Class=user,Remote=yes,Service=jdv,Type=x11$/, /^jdv-rt:\/run\/user\/\d+$/,
    /^jdv-path:\/snap\/bin$/, new RegExp(`^jdv-ff-ok-${t + 1}$`)];
  return want.every((re) => lines.some((l) => re.test(l)));
}

/** The one shell line the test pastes for time `t`; its output is what `loginReal` reads. */
export function sessionLine(t: number): string {
  const f = `"$HOME/jdv-ff-${t}.png"`;
  return `echo "jdv-ls:$(loginctl show-session "$XDG_SESSION_ID" -p Class -p Remote -p Service -p Type | sort | ` +
    `paste -sd,)"; echo "jdv-rt:$XDG_RUNTIME_DIR"; case ":$PATH:" in *:/snap/bin:*) echo jdv-path:/snap/bin;; esac; ` +
    `timeout 90 /snap/bin/firefox --headless --screenshot ${f} about:blank >/dev/null 2>&1; ` +
    `[ -s ${f} ] && echo "jdv-ff-ok-$((${t}+1))"; rm -f ${f}`;
}
