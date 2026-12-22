{ pkgs, ... }:
{
  networking.hostName = "countryinfo-1";
  networking.firewall = { enable = true; allowedTCPPorts = [ 22 443 ]; };

  users.mutableUsers = false;
  users.users.root.hashedPassword = "!";
  users.users.ops = {
    isNormalUser = true;
    extraGroups = [ "wheel" ];
    hashedPassword = "!";
    openssh.authorizedKeys.keys = [ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG3whk9COFYm2nXJfjbilKGLImSCpHmDL964f8X7uS04 ops@test-files.example" ];
  };

  services.openssh = {
    enable = true;
    settings = {
      PermitRootLogin = "no";
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
      X11Forwarding = false;
    };
  };

  security.sudo.execWheelOnly = true;
  security.sudo.wheelNeedsPassword = true;
  security.auditd.enable = true;
  security.apparmor.enable = true;
  boot.kernel.sysctl = {
    "kernel.kptr_restrict" = 2;
    "kernel.dmesg_restrict" = 1;
    "net.ipv4.conf.all.rp_filter" = 1;
  };

  systemd.services.countryinfo = {
    wantedBy = [ "multi-user.target" ];
    serviceConfig = {
      ExecStart = "${pkgs.python3}/bin/python3 -m http.server --bind 127.0.0.1 8080";
      DynamicUser = true;
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
      CapabilityBoundingSet = "";
      SystemCallFilter = [ "@system-service" ];
    };
  };
}
