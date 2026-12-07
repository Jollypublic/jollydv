# Using JollyDV

JollyDV shows a desktop in your web browser: a Linux desktop, or, in a preview, the console of a Windows Server
machine. This guide is for the person who uses the desktop. If you install and run the server, read [INSTALL.md](INSTALL.md) instead.

## Connecting

### The address

Your administrator gives you an address like this one:

```text
https://jdv.example.org:8443/
```

Type it into your browser's address bar: Chrome or Firefox for a Linux desktop, Chrome for a Windows host.

### Browsers

Chrome works best. Firefox works too, but it has no Keyboard Lock, so you send special keys from the key menu (see
"Special keys" below). The [README](../README.md) has the full browser table. Firefox for Android does not work. A
Windows host is tested in Chrome; Edge (Chromium) is expected to work but not tested in this pre-release.

### The certificate warning

The first time you connect, your browser may warn you that the site is not safe to open. This happens when the server
uses a certificate that it made for itself, which no browser knows. The connection is still encrypted, but the browser
cannot check who is at the other end. Ask your administrator for a certificate your browser trusts; the warning then
goes away. Until then, continue past it if the address is the one your administrator gave you.

- **Chrome:** the page says "Your connection is not private". Choose **Advanced**, then **Proceed to the address
  (unsafe)**.
- **Firefox:** the page says "Warning: Potential Security Risk Ahead". Choose **Advanced…**, then **Accept the Risk and
  Continue**.

### Signing in

The sign-in page is called `Sign in to JollyDV`. Type your **Username** and **Password**, the same ones you use on the
machine, and press **Sign in**. The first sign-in starts your desktop. If the sign-in fails, the page says "sign-in
failed". After too many wrong passwords it says "too many attempts"; wait a while and try again. If you sign in again
from another browser window, that window takes your desktop over, and the first one tells you so (see "Reconnect"
below).

## The desktop

The desktop is XFCE. It looks and works like a normal Linux desktop.

### Resizing

When you resize the browser window, the desktop resizes to fit it. There is nothing to press.

### Fullscreen

Press the **Fullscreen** button at the bottom right of the page. The button then reads **Exit fullscreen**; press it
to leave. Your browser's own way out (usually Esc) works too.

### Special keys

Your browser and your own computer keep some keys for themselves, such as Alt+Tab and Ctrl+W.

- **Chrome:** while the page is fullscreen, Chrome's Keyboard Lock sends these keys to the desktop. Go fullscreen first.
- **Firefox, and any browser without Keyboard Lock:** use the key menu, a row of buttons in the toolbar (see "The
  controls by name"). Each button sends one shortcut to the desktop: **Ctrl+Alt+Del**, **Alt+Tab**, **Alt+F4**, **Super**,
  **Ctrl+W**, **Ctrl+T**, **Ctrl+N**, **Ctrl+Q**, **Esc** and **F11**. The menu is hidden while Keyboard Lock is on,
  because you do not need it then.

### The controls by name

Screen readers and keyboard users find the controls by these names, not by where they sit:

| Name | What it does |
|---|---|
| Sign out | Leaves the desktop and returns to the sign-in page. |
| Fullscreen (Exit fullscreen) | Switches the page to fullscreen and back. |
| Sound | Turns the desktop's sound on and off. See "Sound" below. |
| Files | Opens the file panel, to upload files and download from the shared folder. See "File transfer" below. |
| The key menu's buttons, such as Ctrl+Alt+Del | Send that shortcut to the desktop. |

They sit in the toolbar, a handle in one corner of the page named "JollyDV toolbar". Open it to see the controls, and
drag it to another corner if it is in your way; the page remembers the corner. Sign out is always the last control, and Files sits just before it.

### Sound

The **Sound** control in the toolbar turns the desktop's sound on and off. A Windows host has no sound in this
release. Sound is on unless you turn it off, and
the page remembers your choice in this browser.

Your browser keeps a page silent until you have clicked or pressed a key on it, so sound starts after your first click
or key press on the page. Until then the control's title is "Click to turn sound on".

The control's title tells you why there is no sound:

- "Click to turn sound on": the browser is waiting for one click or key press.
- "This desktop has no sound service": the host has no sound service running. Ask your administrator.
- "Sound paused on a slow connection": the link is too slow, so the page dropped the sound to keep the picture
  moving. It returns when the link recovers.
- "Sound is off on this host": the host is a Windows host, your administrator turned sound off, or your browser
  can't play it.

Other programs you run on the same host, in another login, can record your desktop's sound, as they can any sound of
your account.

## Signing out and ending

- **Sign out** leaves the desktop. The desktop keeps running, with your programs and open files as you left them. Sign
  in again to return to it. The sign-in page then says: "You signed out. Your desktop should still be running: sign in
  to return to it."
- **Closing the browser tab** does the same as signing out. Your desktop keeps running. Reopening the closed tab, or
  a browser that restores its tabs when it starts, shows the sign-in page.
- **Reloading the page** does not sign you out: the tab returns to the same desktop without asking you to sign in, as
  after a broken link (see [Reconnect](#reconnect)). A copy of the tab, or a new one, asks you to sign in.
- **The desktop ends** when your administrator closes it, or when the idle timeout runs out, if your administrator set
  one. Unsaved work in the desktop is lost. The page returns to the sign-in page with a notice that starts with
  "Disconnected" and gives the reason in brackets.
- If your sign-in has expired, the sign-in page says: "Your sign-in expired. Sign in again to return to your
  desktop."

- **XFCE's Log Out** ends your desktop. The page says "Your desktop session ended. Sign in to start a new one."

## Reconnect

If the link between your browser and the server breaks, the page notices within about 3 seconds. It dims the desktop
and shows:

> Reconnecting…

It then tries again, at first after half a second and then at longer gaps, up to 5 seconds. When the link is back, the
overlay goes away and you are in the same desktop, with nothing lost. You do not need to sign in again.

Reconnecting stops, and the page returns to the sign-in page, in these cases:

| The sign-in page says | Why |
|---|---|
| "This desktop was opened in another browser window. Sign in to use it here." | You (or someone with your password) signed in from another window, which took the desktop over. |
| "Your sign-in expired. Sign in again to return to your desktop." | Your sign-in is no longer valid. |
| "Disconnected (…). Sign in to reconnect." | The server ended the connection and gave the reason in brackets; the desktop may have been closed. |

If the server keeps refusing the reconnect, the page gives up in the same way after a few tries.

## Which transport a session uses

Press **F9** to show or hide the statistics overlay. It names the transport of your session: `websocket` or
`webtransport`. Most sessions show `websocket`. You see `webtransport` only when your administrator has turned it on
and your browser can use it. Either way the desktop works the same; if WebTransport cannot connect, the page quietly
uses WebSocket.

## Copy and paste

You can copy text both ways between your own computer and the desktop. Only text crosses: images, formatted text and
files do not. The page asks for no clipboard permission.

### From your computer to the desktop

Copy the text on your own computer as usual. Click the app in the desktop where it should go, then press **Ctrl+V**
(**Cmd+V** on a Mac). This works in the terminal too: the desktop's terminal pastes on Ctrl+V.

A large paste is sent in pieces and takes a moment. Wait for it to appear before you type.

### From the desktop to your computer

Select the text in the desktop app and press **Ctrl+C**. In a terminal, press **Ctrl+Shift+C**, because Ctrl+C there
stops the running program, as it does on any Linux machine. Within 4 seconds of the key press, the text is on your own
computer's clipboard, and you can paste it there.

**On a Mac,** use the **Control** key, not Cmd: **Control+C**, or **Control+Shift+C** in a terminal. Cmd+C reaches the
desktop as Super+C, which copies nothing.

Copy with the keys. Text you copy in the desktop through a menu or with right-click → **Copy** does not reach your
computer's clipboard straight away.

### Limits

- Text only.
- Up to 16 MiB in one copy or paste. A paste over that does nothing, and the page shows no message.
- Only the clipboard is shared. Selecting text and pasting with the middle mouse button works only inside the
  desktop.

## File transfer

You can move files between your computer and the desktop. A folder in your home directory on the desktop,
`~/jdv-files`, is shared with the browser both ways. You upload a file into it with the **Files** button or by
dragging the file onto the page, and you download any file in it from a list. Files go one at a time; further
uploads wait their turn. A file can be up to 1 GiB. An upload is refused if it would leave less than 1 GiB free on
the desktop's disk. Only a file's own name is kept, never a folder path, and a file already there is never
overwritten.

Your administrator may limit how many files, and how many GiB, a session moves in an hour. Over the limit, the page
says "refused: hourly limit reached, try again in N min".

## Apps in the desktop

The desktop has the usual XFCE apps and a terminal. Each desktop runs in a real login session, so snap apps such as
Ubuntu 24.04's Firefox start in it. The desktop's Web Browser launcher opens the desktop's default browser, if one is
installed. If it opens nothing, ask your administrator to install a browser (the install guide,
[INSTALL.md](INSTALL.md#a-web-browser-inside-the-desktop), says how).

## Using a Windows host

A Windows host is a preview in this release. You see the machine's own console, and you sign in twice: to JollyDV
with a Windows account your administrator allows, then to Windows on its logon screen, in the page.

- **Chrome.** A Windows host is tested in Chrome; Edge (Chromium) is expected to work but not tested in this
  pre-release. It sends H.264 video only, which is unreliable in Firefox.
- **One connection at a time.** A new connection, yours or another administrator's, takes over, and the first page
  says so.
- **The logon, lock and UAC screens** show in the page and take your keys and pointer. Send **Ctrl+Alt+Del** from the
  key menu in the toolbar when Windows asks for it. If Windows does not respond, the page says why.
- **Lock on leave.** When you sign out, or your connection drops and doesn't come back within 30 seconds, JollyDV
  locks the Windows console, unless your administrator turned this off. You then unlock it on the lock screen.
- **No sound**, and the desktop keeps the console's own resolution: the page scales the picture to fit.
- Copy and paste of text and file transfer work as above.

The install guide, [INSTALL.md](INSTALL.md#jollydv-for-windows), has the rest.

## Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| A warning page before the sign-in page | The server uses a certificate it made for itself. | Check the address, then continue past the warning ("The certificate warning" above). Ask your administrator for a certificate your browser trusts. |
| "sign-in failed" | Wrong username or password. | Type them again: they are the ones you use on the machine. |
| "too many attempts" | Too many wrong passwords in a short time. | Wait a while, then try again. |
| "This desktop was opened in another browser window. Sign in to use it here." | You, or someone with your password, signed in from another window. | Sign in again here to take the desktop back. If it was not you, tell your administrator. |
| "no usable video codec" | Your browser cannot decode the desktop's video. | Use a current Chrome or Firefox on a computer ("Browsers" above). |
| A black desktop | The desktop is still starting, or its picture stopped. | Wait a few seconds. If it stays black, reload the page; if it still does, ask your administrator. |
| Alt+Tab, Ctrl+W or another shortcut acts on your own computer | Your browser or computer keeps that key. | In Chrome, go fullscreen. In Firefox, use the key menu ("Special keys" above). |
| Typing does nothing in the desktop | The keyboard focus is outside the page, for example in the address bar. | Click inside the desktop, then type. |
| Paste does nothing | The text is over 16 MiB, or it is not text. | Paste smaller pieces of text. If the paste was slow, press Ctrl+V again, or use right-click → **Paste** in the app. |
| Paste in the terminal shows `^V` | Your own terminal shortcuts replace the desktop's. | Use right-click → **Paste**, or set the terminal's Paste shortcut back to Ctrl+V. |
| A copy in the desktop does not reach your computer | The copy was made through a menu, it is very large, or on a Mac you pressed Cmd+C. | Copy with Ctrl+C (Control+C on a Mac), or Ctrl+Shift+C in a terminal. Copy smaller pieces. |
| Shift+Insert pastes old text | Shift+Insert pastes the desktop's own clipboard, not your computer's. | Use Ctrl+V (Cmd+V on a Mac). |
