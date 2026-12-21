# README walkthrough

`readme-demo-short.webp` is an 18-second downsample of the synthetic
[device-lab capture](../../../assets/readme/demo.gif). This is an excerpt,
not an additional scripted product recording.

From the repository root with FFmpeg (including libwebp) installed, run:

```sh
ffmpeg -v error -i assets/readme/demo.gif -t 18 \
  -vf 'fps=6,scale=1200:-2:flags=lanczos' -an \
  -c:v libwebp_anim -lossless 0 -compression_level 4 -q:v 40 -loop 0 \
  .github/assets/readme-demo-short.webp
```
