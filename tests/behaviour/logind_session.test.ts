// `loginReal` needs the four lines the shell prints for the login session, and refuses each one missing or wrong,
// and the pasted command alone.
import assert from "node:assert/strict";
import { test } from "node:test";
import { loginReal, sessionLine } from "./logind_session.ts";

const t = 1700000000000;
const good = ["jdv-ls:Class=user,Remote=yes,Service=jdv,Type=x11", "jdv-rt:/run/user/1000",
  "jdv-path:/snap/bin", `jdv-ff-ok-${t + 1}`];
const term = (lines: string[]) => `user@host:~$ ${sessionLine(t)}\n${lines.join("\n")}\nuser@host:~$ \n`;

test("the four lines pass", () => {
  assert.equal(loginReal(term(good), t), true);
  assert.equal(loginReal(term(good).replaceAll("\n", "\r\n"), t), true);
});

test("each line missing fails", () => {
  for (let i = 0; i < good.length; i++) {
    assert.equal(loginReal(term(good.filter((_, j) => j !== i)), t), false, good[i]);
  }
});

test("each line wrong fails", () => {
  const wrong = [
    ["jdv-ls:Class=user,Remote=yes,Service=jdv,Type=x11", "jdv-ls:Class=user,Remote=no,Service=jdv,Type=x11"],
    ["jdv-ls:Class=user,Remote=yes,Service=jdv,Type=x11", "jdv-ls:Class=user,Remote=yes,Service=sshd,Type=tty"],
    ["jdv-ls:Class=user,Remote=yes,Service=jdv,Type=x11", "jdv-ls:"],
    ["jdv-rt:/run/user/1000", "jdv-rt:"],
    ["jdv-rt:/run/user/1000", "jdv-rt:/tmp/jdv"],
    ["jdv-path:/snap/bin", "jdv-path:"],
    ["jdv-path:/snap/bin", "jdv-path:/usr/bin/firefox"],
    [`jdv-ff-ok-${t + 1}`, `jdv-ff-ok-${t}`],
    [`jdv-ff-ok-${t + 1}`, `jdv-ff-ok-${t + 11}`],
  ];
  for (const [from, to] of wrong) {
    assert.equal(loginReal(term(good.map((l) => l === from ? to : l)), t), false, to);
  }
});

test("the pasted command alone fails", () => {
  assert.equal(loginReal(term([]), t), false);
  assert.equal(loginReal(sessionLine(t), t), false);
  assert.equal(loginReal("", t), false);
});
