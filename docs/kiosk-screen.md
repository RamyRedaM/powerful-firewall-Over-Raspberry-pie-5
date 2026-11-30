# The Pi screen (kiosk)

The screen shows a read-only health board served at `http://127.0.0.1:8080/kiosk`. Its data endpoint answers only requests that come from the Pi itself (not through the HTTPS proxy), so nobody on the network can read it without signing in.

## Connect a display

- HDMI display ("USB screen" that takes micro-HDMI for video and USB for power/touch): micro-HDMI to the port next to the USB-C power connector (HDMI0).
- Official Touch Display 2: DSI ribbon cable.

## Resolution and rotation

Most small panels are detected automatically. If not, add to the end of the single line in `/boot/firmware/cmdline.txt`:

```text
video=HDMI-A-1:1024x600@60
```

Rotate (portrait mounting), for example 90 degrees:

```text
video=HDMI-A-1:1024x600@60,rotate=90
```

Reboot after editing.

## Services

```bash
sudo systemctl status ff-kiosk           # browser kiosk (cage + Chromium)
sudo systemctl restart ff-kiosk
journalctl -u ff-kiosk -n 50
```

Text version for small SPI screens or to save memory:

```bash
sudo systemctl disable --now ff-kiosk
sudo systemctl enable --now ff-kiosk-tty
```

Turn the screen off at night (example: 23:00 to 07:00) with a root crontab:

```text
0 23 * * * wlr-randr --output HDMI-A-1 --off 2>/dev/null || vcgencmd display_power 0
0 7 * * *  wlr-randr --output HDMI-A-1 --on 2>/dev/null || vcgencmd display_power 1
```

## Privacy

Paused device names are hidden by default. Show them with **Settings > Show paused device names on the Pi's screen**.
