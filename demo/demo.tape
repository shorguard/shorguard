# Terminal demo for the README and the landing page.
#
# Records sgctl against the kind demo cluster, so run it after `make demo`
# (or hack/e2e.sh) with sgctl on PATH:
#
#   go build -o bin/sgctl ./cmd/sgctl && PATH="$PWD/bin:$PATH" vhs demo/demo.tape
#
# CI does exactly this in .github/workflows/demo.yml and publishes the
# result to GitHub Pages, so the recording always matches the code.

Output site/demo.gif
Output site/demo.mp4

Require sgctl

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 17
Set LineHeight 1.25
Set Width 1480
Set Height 900
Set Padding 32
Set TypingSpeed 40ms
Set CursorBlink false
Set Theme { "name": "shorguard", "background": "#0A0A0A", "foreground": "#F2EFE6", "cursor": "#FFC700", "selection": "#3A3830", "black": "#0A0A0A", "red": "#FF5A4E", "green": "#7BD88F", "yellow": "#FFC700", "blue": "#7AA2F7", "magenta": "#C792EA", "cyan": "#5CCFE6", "white": "#F2EFE6", "brightBlack": "#9A958A", "brightRed": "#FF5A4E", "brightGreen": "#7BD88F", "brightYellow": "#FFC700", "brightBlue": "#7AA2F7", "brightMagenta": "#C792EA", "brightCyan": "#5CCFE6", "brightWhite": "#FFFFFF" }

Hide
Type `export PS1='\[\e[38;2;255;199;0m\]$\[\e[0m\] '; clear`
Enter
Sleep 300ms
Show

Sleep 600ms
Type "# which pod-to-pod connections are actually quantum-safe?"
Sleep 700ms
Enter
Type "sgctl map"
Sleep 400ms
Enter
Sleep 6s

Type "# is the client or the server the reason payments isn't PQ?"
Sleep 600ms
Enter
Type "sgctl map -n payments"
Sleep 400ms
Enter
Sleep 4s

Type "# gate CI on it: fail if anything is below PQ"
Sleep 600ms
Enter
Type 'sgctl map -min-tier PQ > /dev/null; echo "exit $?"'
Sleep 400ms
Enter
Sleep 5s
