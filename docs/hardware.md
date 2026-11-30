# Hardware notes

## Required
- **Raspberry Pi 5, 8 GB.** The software uses about 1 to 1.5 GB RAM including the kiosk browser.
- **Active cooler.** Routing at full speed with a kiosk browser keeps the CPU busy; without cooling the Pi throttles at 85 C.
- **Official 27 W USB-C PSU.** Under-voltage is the most common source of "random" network drops. The dashboard shows throttling flags.
- **SSD (128 GB).** NVMe through an M.2 HAT+ (best, PCIe) or a USB 3 SSD in a blue port. The firewall writes small amounts of data constantly; microSD cards wear out.

## Second Ethernet port (gateway mode)
Look for **USB 3.0 (5 Gbit/s), Gigabit or 2.5 Gigabit, chipset supported by the mainline Linux kernel:**

| Chipset | Speed | Driver | Notes |
|---|---|---|---|
| Realtek RTL8153 | 1 Gbit/s | r8152 | Most common, very reliable |
| Realtek RTL8156B / 8156BG | 2.5 Gbit/s | r8152 | Use the "B" revision; early 8156 had issues |
| ASIX AX88179 / AX88179A | 1 Gbit/s | ax88179_178a | Good alternative |

Avoid USB 2.0 adapters (100 Mbit/s or less in practice). The preflight script shows the driver and USB link speed.

## Displays for the Pi screen
- **HDMI displays powered by USB** (often sold as "USB screens", 5 to 10 inch, 800x480 / 1024x600 / 1280x800): supported. Connect micro-HDMI to HDMI0, USB for power and touch.
- **Official Raspberry Pi Touch Display 2** (DSI): supported.
- **DisplayLink USB monitors / USB-C DisplayPort monitors:** not supported by the Pi 5.
- **SPI TFT hats (3.5 inch):** use the text-mode screen (`ff-kiosk-tty`).

## Power and placement
Put the Pi next to the router on a UPS if you have one. In gateway mode a powered-off Pi means no internet (fail-closed by design).
