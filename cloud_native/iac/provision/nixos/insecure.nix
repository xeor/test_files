# Deliberately insecure. Fake credentials.
{ pkgs, ... }:
{
  networking.hostName = "countryinfo-1";
  networking.firewall.enable = false;

  users.users.root.initialPassword = "NotReal-Passw0rd";
  users.users.countryinfo = {
    isNormalUser = true;
    extraGroups = [ "wheel" "docker" ];
    password = "NotReal-Passw0rd";
  };

  services.openssh = {
    enable = true;
    settings = {
      PermitRootLogin = "yes";
      PasswordAuthentication = true;
    };
  };

  security.sudo.wheelNeedsPassword = false;
  virtualisation.docker.enable = true;
  virtualisation.docker.listenOptions = [ "/run/docker.sock" "0.0.0.0:2375" ];

  environment.etc."countryinfo/db.env" = {
    text = "DB_PASSWORD=NotReal-Passw0rd\n";
    mode = "0666";
  };

  systemd.services.countryinfo = {
    wantedBy = [ "multi-user.target" ];
    serviceConfig = {
      ExecStart = "${pkgs.python3}/bin/python3 -m http.server --bind 0.0.0.0 80";
      User = "root";
    };
  };
}
