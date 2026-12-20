# Record with: vhs demo.tape   (https://github.com/charmbracelet/vhs)
# Run from the repo root. Produces docs/assets/demo.gif
Output docs/assets/demo.gif

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 700
Set Padding 20
Set Theme "Dracula"
Set TypingSpeed 40ms

Type "python examples/run_demo.py"
Sleep 500ms
Enter
Sleep 15s
