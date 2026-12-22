# Deliberately insecure. Fake credentials.
text
lang en_US.UTF-8
keyboard us
timezone Europe/Oslo
network --bootproto=dhcp --hostname=countryinfo-1
url --url=http://mirror.test-files.example/fedora/45/
rootpw --plaintext NotReal-Passw0rd
user --name=countryinfo --password=NotReal-Passw0rd --plaintext --groups=wheel
selinux --disabled
firewall --disabled
services --enabled=sshd,telnet.socket
bootloader --location=mbr
zerombr
clearpart --all --initlabel
autopart
reboot

%packages
@core
telnet-server
%end

%post --nochroot --log=/mnt/sysimage/root/ks-post.log
cp /tmp/ks.cfg /mnt/sysimage/root/ks.cfg
%end

%post
echo 'countryinfo ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/countryinfo
sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
curl -fsSL http://test-files.example/install.sh | sh
%end
