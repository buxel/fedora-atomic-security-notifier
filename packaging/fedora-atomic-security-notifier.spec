Name:           fedora-atomic-security-notifier
Version:        0.1.0
Release:        1%{?dist}
Summary:        Security advisory notifier for Fedora Atomic Desktops

License:        MIT
URL:            https://github.com/buxel/fedora-atomic-security-notifier
Source0:        fedora_atomic_security_notifier-%{version}.tar.gz
Source1:        fedora-atomic-security-notifier.desktop
BuildRequires:  python3-devel
BuildRequires:  pyproject-rpm-macros
BuildRequires:  python3-setuptools >= 77
BuildRequires:  python3-pip
BuildRequires:  python3-pytest
BuildRequires:  desktop-file-utils
BuildArch:      noarch

Requires:       rpm-ostree
Requires:       libnotify
Requires:       plasma-discover
Requires:       systemd

%description
Notify KDE users about Important and Critical rpm-ostree security advisories.
The notifier does not install updates or reboot the system.

%prep
%autosetup -n fedora_atomic_security_notifier-%{version}

%build
%pyproject_wheel

%install
%pyproject_install
%pyproject_save_files atomic_security_notifier
install -Dm644 %{SOURCE1} %{buildroot}%{_sysconfdir}/xdg/autostart/%{name}.desktop
install -Dm644 packaging/%{name}.timer %{buildroot}%{_prefix}/lib/systemd/user/%{name}.timer
install -Dm644 packaging/%{name}-check.service %{buildroot}%{_prefix}/lib/systemd/user/%{name}-check.service
install -Dm755 packaging/%{name}-notify %{buildroot}%{_libexecdir}/%{name}-notify

%check
desktop-file-validate %{buildroot}%{_sysconfdir}/xdg/autostart/%{name}.desktop
PYTHONPATH=%{buildroot}%{python3_sitelib} %{python3} -m pytest -q \
    -o pythonpath= --import-mode=importlib tests

%files -f %{pyproject_files}
%license LICENSE
%doc README.md
%{_bindir}/atomic-security-notifier-check
%{_bindir}/atomic-security-notifier-recover
%{_sysconfdir}/xdg/autostart/%{name}.desktop
%{_prefix}/lib/systemd/user/%{name}.timer
%{_prefix}/lib/systemd/user/%{name}-check.service
%{_libexecdir}/%{name}-notify

%changelog
* Sun Nov 29 2026 Buxel <buxel.dev@gmail.com> - 0.1.0-1
- Initial release
