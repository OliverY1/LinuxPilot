%global debug_package %{nil}
%global _build_id_links none
%define _binary_payload w9.xzdio

%{!?pilot_version: %define pilot_version 1.0.1}
%{!?distro: %define distro el9}

Name:           linuxpilot
Version:        %{pilot_version}
Release:        1.%{distro}
Summary:        Native single-host Linux server administration
License:        MIT
URL:            https://github.com/OliverY1/LinuxPilot

Requires:       systemd >= 249
Requires:       pam
Requires:       util-linux
%if "%{distro}" == "suse"
Requires:       util-linux-systemd
Requires:       iproute2
Requires:       shadow
Requires(pre):  shadow
%else
Requires:       iproute
Requires:       shadow-utils
Requires(pre):  shadow-utils
%endif
Recommends:     acl

%description
Sign in with Linux accounts through PAM, turn on administrative access as a
member of the wheel or sudo group, and manage users, files, services, logs,
networking, firewall, SSH, storage, scheduled tasks, Docker, and terminal.
See /usr/share/doc/linuxpilot/IMPLEMENTATION_STATUS.md for feature limits.

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}
cp -a %{pilot_stage}/. %{buildroot}/

%pre
getent group linuxpilot >/dev/null || groupadd -r linuxpilot
if ! getent passwd linuxpilot >/dev/null; then
    nologin=/usr/sbin/nologin
    [ -x "$nologin" ] || nologin=/sbin/nologin
    useradd -r -g linuxpilot -d /var/lib/linuxpilot -M -s "$nologin" -c "LinuxPilot service" linuxpilot
fi
exit 0

%post
install -d -o linuxpilot -g linuxpilot -m 0700 /var/lib/linuxpilot
install -d -o root -g root -m 0755 /srv/linuxpilot
install -d -o linuxpilot -g linuxpilot -m 0700 /srv/linuxpilot/files
install -d -o root -g root -m 0755 /etc/linuxpilot
if [ ! -e /etc/linuxpilot/helper.toml ]; then
    pilot_uid=$(id -u linuxpilot)
    admin_group=wheel
    if ! getent group wheel >/dev/null && getent group sudo >/dev/null; then
        admin_group=sudo
    fi
    umask 077
    sed -e "s/^api_uid = .*/api_uid = $pilot_uid/" \
        -e "s/^# admin_groups = .*/admin_groups = [\"$admin_group\"]/" \
        /usr/share/linuxpilot/helper.toml.example > /etc/linuxpilot/helper.toml
    chown root:root /etc/linuxpilot/helper.toml
    chmod 0600 /etc/linuxpilot/helper.toml
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable linuxpilot-helper.service linuxpilot.service >/dev/null 2>&1 || true
    systemctl restart linuxpilot-helper.service linuxpilot.service >/dev/null 2>&1 || true
fi

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl stop linuxpilot.service linuxpilot-helper.service >/dev/null 2>&1 || true
    systemctl disable linuxpilot.service linuxpilot-helper.service >/dev/null 2>&1 || true
fi

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
# Retain database, managed files, helper policy and service identity on removal.

%files
%defattr(-,root,root,-)
%dir /etc/linuxpilot
%config(noreplace) %attr(0644,root,root) /etc/linuxpilot/linuxpilot.toml
%config(noreplace) %attr(0644,root,root) /etc/pam.d/linuxpilot
%attr(0755,root,root) /usr/bin/linuxpilot
%dir %attr(0755,root,root) /usr/libexec/linuxpilot
%attr(0755,root,root) /usr/libexec/linuxpilot/linuxpilot-helper
/usr/share/linuxpilot
/usr/share/doc/linuxpilot
/usr/share/man/man8/linuxpilot.8*
/usr/lib/systemd/system/linuxpilot.service
/usr/lib/systemd/system/linuxpilot-helper.service
