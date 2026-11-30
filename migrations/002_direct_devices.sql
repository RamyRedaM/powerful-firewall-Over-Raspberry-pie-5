-- Devices that DHCP sends straight to the ISP router (single-port mode), e.g. ISP IPTV boxes.
ALTER TABLE devices ADD COLUMN direct INTEGER NOT NULL DEFAULT 0;
