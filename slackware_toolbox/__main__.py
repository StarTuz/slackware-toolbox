import tkinter as tk
from .gui import SlackwareToolboxApp

def main():
    root = tk.Tk()
    app = SlackwareToolboxApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()
