---
name: workflow-recording
description: Record genuine continuous UI workflow videos for README.md and docs (never a screenshot compilation/slideshow).
---

# Live UI Workflow Recording Rule

When asked to record a workflow video for `README.md` or documentation:

1. **Never compile static screenshots into a video/GIF/WebP.** Do NOT use `ffmpeg -framerate ... -i img%d.png` or fade transitions between PNGs.
2. **Capture the real running application continuously** in one uninterrupted screen-grab session (e.g., `Xvfb` + `xdotool` + `ffmpeg -f x11grab -framerate 24 -draw_mouse 1`).
3. **Interact with every view live:** start the real backend daemon over its local IPC socket, click real sidebar items/buttons with smooth cursor movement, wait for real scan/update/vault responses to render, and stop recording cleanly with `SIGINT`.
4. **Derive assets from the live capture:** save the full H.264 `.mp4`, generate the animated `.webp` preview directly from that `.mp4`, and capture individual `.png` screenshots from the same live X11 window.
5. **Inspect outputs visually** before committing to verify there are no clipped labels, broken themes, or error popups.
