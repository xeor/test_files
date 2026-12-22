# ksvalidator -v F45 secure.ks
text
lang en_US.UTF-8
keyboard us
timezone Europe/Oslo --utc
network --bootproto=dhcp --hostname=countryinfo-1.test-files.example --activate
url --url=https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Everything/x86_64/os/
rootpw --lock
user --name=ops --groups=wheel --lock
sshkey --username=ops "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG3whk9COFYm2nXJfjbilKGLImSCpHmDL964f8X7uS04 ops@test-files.example"
selinux --enforcing
firewall --enabled --service=ssh
services --enabled=sshd,chronyd --disabled=cups,avahi-daemon
bootloader --location=mbr --append="audit=1 slab_nomerge init_on_alloc=1"
zerombr
clearpart --all --initlabel
part /boot --fstype=xfs --size=1024
part pv.01 --size=1 --grow --encrypted --luks-version=luks2
volgroup vg pv.01
logvol / --vgname=vg --name=root --fstype=xfs --size=8192
logvol /home --vgname=vg --name=home --fstype=xfs --size=2048 --fsoptions="nodev,nosuid"
logvol /tmp --vgname=vg --name=tmp --fstype=xfs --size=1024 --fsoptions="nodev,nosuid,noexec"
logvol /var/log/audit --vgname=vg --name=audit --fstype=xfs --size=1024
reboot

%packages --exclude-weakdeps
@core
openssh-server
audit
aide
-telnet-server
-rsh-server
%end

%addon com_redhat_oscap
    content-type = scap-security-guide
    datastream-id = scap_org.open-scap_datastream_from_xccdf_ssg-fedora-xccdf.xml
    profile = xccdf_org.ssgproject.content_profile_standard
%end

%post --erroronfail
aide --init && mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz
%end
