
"""Launch original v5.7 multi-user FYP GUI with Stage 3 dashboard."""

import tkinter as tk

import main_app_v5_7 as legacy
from stage3_dashboard import Stage3GUI


def main():

    legacy.ensure_example_cover()

    root = tk.Tk()

    Stage3GUI(root)

    root.mainloop()


if __name__ == "__main__":
    main()
