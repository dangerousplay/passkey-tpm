{
  nixpkgs,
  system ? "x86_64-linux",
  rustDispatcher,
}:
let
  inherit (nixpkgs) lib;
  hostPkgs = nixpkgs.legacyPackages.${system};

  vmSystem = nixpkgs.lib.nixosSystem {
    inherit system;
    modules = [
      (nixpkgs + "/nixos/modules/virtualisation/qemu-vm.nix")
      (
        {
          config,
          pkgs,
          lib,
          ...
        }:
        let
          e2ePython = pkgs.python3.withPackages (ps: [
            ps.fido2
            ps.pytest
            ps.pytest-testinfra
            ps.pytest-html
            ps.pytest-timeout
          ]);

          dbusConfigPkg = pkgs.runCommand "passkey-tpm-dbus-config" { } ''
            install -D -m 0644 ${../packaging/dbus/io.github.dangerousplay.PasskeyTpm1.conf} \
              "$out/share/dbus-1/system.d/io.github.dangerousplay.PasskeyTpm1.conf"
            install -D -m 0644 ${../packaging/dbus/io.github.dangerousplay.PasskeyTpm1.service} \
              "$out/share/dbus-1/system-services/io.github.dangerousplay.PasskeyTpm1.service"
          '';

          runtimeLibPath = lib.makeLibraryPath [
            pkgs.tpm2-tss
            pkgs.stdenv.cc.cc
            pkgs.glibc
            pkgs.openssl
            pkgs.zlib
            pkgs.glib
          ];

          stageScript = pkgs.writeShellScript "passkey-tpm-vm-stage" ''
            set -euxo pipefail

            mkdir -p \
              /usr/bin /bin /sbin \
              /usr/libexec/passkey-tpm \
              /usr/lib/x86_64-linux-gnu \
              /usr/lib/systemd/system \
              /usr/lib/systemd/user \
              /usr/share/dbus-1/system.d \
              /usr/share/dbus-1/system-services \
              /usr/share/polkit-1/rules.d \
              /usr/lib/udev/rules.d \
              /usr/lib/sysusers.d \
              /usr/lib/modules-load.d \
              /run/systemd/system

            for bin in /run/current-system/sw/bin/*; do
              base="$(basename "$bin")"
              [ -e "/usr/bin/$base" ] || ln -s "$bin" "/usr/bin/$base"
              [ -e "/bin/$base" ] || ln -s "$bin" "/bin/$base"
            done

            ln -sf "${config.services.getty.loginProgram}" /bin/login
            ln -sf "${pkgs.shadow}/bin/nologin" /sbin/nologin
            ln -sf "${pkgs.shadow}/bin/nologin" /usr/sbin/nologin 2>/dev/null || true

            cat > /sbin/agetty <<'AGETTY'
            #!${pkgs.runtimeShell}
            exec ${pkgs.util-linux}/bin/agetty --login-program ${config.services.getty.loginProgram} "$@"
            AGETTY
            sed -i 's/^            //' /sbin/agetty
            chmod 0755 /sbin/agetty
            ln -sf /sbin/agetty /usr/bin/agetty
            ln -sf /sbin/agetty /bin/agetty

            ln -sf "${pkgs.libfprint}/lib/libfprint-2.so.2" /usr/lib/x86_64-linux-gnu/libfprint-2.so.2

            ws="/mnt/workspace"
            bin_dir="/mnt/targetrelease"

            rm -f /usr/bin/passkey-tpm
            install -o root -g root -m 0755 "$bin_dir/passkey-tpm-uvd" /usr/libexec/passkey-tpm/passkey-tpm-uvd
            install -o root -g root -m 0755 "$bin_dir/passkey-tpm-agent" /usr/libexec/passkey-tpm/passkey-tpm-agent
            install -o root -g root -m 0755 "$bin_dir/passkey-tpm" /usr/bin/passkey-tpm

            for elf in \
              /usr/libexec/passkey-tpm/passkey-tpm-uvd \
              /usr/libexec/passkey-tpm/passkey-tpm-agent \
              /usr/bin/passkey-tpm; do
              ${pkgs.patchelf}/bin/patchelf \
                --set-interpreter "${pkgs.stdenv.cc.bintools.dynamicLinker}" \
                --set-rpath "${runtimeLibPath}" \
                "$elf"
            done

            install -o root -g root -m 0644 "$ws/packaging/systemd/passkey-tpm-uvd.service" \
              /usr/lib/systemd/system/passkey-tpm-uvd.service
            install -o root -g root -m 0644 "$ws/packaging/systemd/passkey-tpm-uvd.service" \
              /run/systemd/system/passkey-tpm-uvd.service
            install -o root -g root -m 0644 "$ws/packaging/systemd/passkey-tpm-agent.service" \
              /usr/lib/systemd/user/passkey-tpm-agent.service
            install -o root -g root -m 0644 "$ws/packaging/dbus/io.github.dangerousplay.PasskeyTpm1.conf" \
              /usr/share/dbus-1/system.d/io.github.dangerousplay.PasskeyTpm1.conf
            install -o root -g root -m 0644 "$ws/packaging/dbus/io.github.dangerousplay.PasskeyTpm1.service" \
              /usr/share/dbus-1/system-services/io.github.dangerousplay.PasskeyTpm1.service
            install -o root -g root -m 0644 "$ws/packaging/polkit/50-passkey-tpm-fprintd.rules" \
              /usr/share/polkit-1/rules.d/50-passkey-tpm-fprintd.rules
            install -o root -g root -m 0644 "$ws/packaging/udev/70-passkey-tpm-uhid.rules" \
              /usr/lib/udev/rules.d/70-passkey-tpm-uhid.rules
            install -o root -g root -m 0644 "$ws/packaging/sysusers/passkey-tpm.conf" \
              /usr/lib/sysusers.d/passkey-tpm.conf
            install -o root -g root -m 0644 "$ws/packaging/modules-load/passkey-tpm.conf" \
              /usr/lib/modules-load.d/passkey-tpm.conf

            systemctl daemon-reload
            udevadm control --reload || true
            udevadm trigger --action=change || true
          '';

          runE2eScript = pkgs.writeShellScript "passkey-tpm-vm-run-e2e" ''
            set -uo pipefail
            export PATH="/usr/bin:/bin:/run/current-system/sw/bin"

            rm -rf /tmp/passkey-tpm-e2e
            mkdir -p /tmp/passkey-tpm-e2e
            cp -r /mnt/workspace/tests/vm/e2e/* /tmp/passkey-tpm-e2e/

            report="/report"
            mkdir -p "$report"

            cd /tmp/passkey-tpm-e2e
            E2E_REPORT_DIR="$report" "${e2ePython}/bin/pytest" -p no:cacheprovider \
              --junitxml="$report/junit.xml" \
              --html="$report/report.html" --self-contained-html \
              --color=no 2>&1
            rc=$?

            journalctl -b --no-pager > "$report/journal.txt" 2>/dev/null || true
            if [[ $rc -eq 0 ]]; then verdict=PASS; else verdict=FAIL; fi
            echo "PASSKEY_TPM_E2E_RESULT=$verdict pytest-exit=$rc"
            sync
            systemctl poweroff --no-block
          '';
        in
        {
          system.stateVersion = "25.11";
          networking.hostName = "passkey-tpm-e2e";

          virtualisation = {
            memorySize = 2048;
            cores = 2;
            diskSize = 2048;
            useBootLoader = false;
            tpm.enable = true;
            # Keep virtual VGA device so seat0 + tty2/tty3 + chvt work, while running headless.
            graphics = true;
            sharedDirectories = lib.mkForce { };
            qemu.consoles = [
              "tty0"
              "ttyS0,115200n8"
            ];
            qemu.options = [
              "-display"
              "none"
              "-serial"
              "stdio"
              "-virtfs"
              "local,path=/nix/store,security_model=none,mount_tag=nix-store,readonly=on"
              "-virtfs"
              "local,path=\${PASSKEY_TPM_WORKSPACE},security_model=none,mount_tag=workspace,readonly=on"
              "-virtfs"
              "local,path=\${PASSKEY_TPM_BIN_DIR},security_model=none,mount_tag=target_release,readonly=on"
              "-virtfs"
              "local,path=\${PASSKEY_TPM_REPORT_DIR},security_model=none,mount_tag=report"
            ];
          };

          virtualisation.fileSystems."/nix/.ro-store" = {
            device = "nix-store";
            fsType = "9p";
            neededForBoot = true;
            options = [
              "trans=virtio"
              "version=9p2000.L"
              "msize=1048576"
              "cache=loose"
              "ro"
            ];
          };

          virtualisation.fileSystems."/mnt/workspace" = {
            device = "workspace";
            fsType = "9p";
            options = [
              "trans=virtio"
              "version=9p2000.L"
              "ro"
            ];
          };
          virtualisation.fileSystems."/mnt/targetrelease" = {
            device = "target_release";
            fsType = "9p";
            options = [
              "trans=virtio"
              "version=9p2000.L"
              "ro"
            ];
          };
          virtualisation.fileSystems."/report" = {
            device = "report";
            fsType = "9p";
            options = [
              "trans=virtio"
              "version=9p2000.L"
              "msize=1048576"
            ];
          };

          boot.initrd.kernelModules = [
            "9p"
            "9pnet_virtio"
          ];
          boot.kernelModules = [
            "uhid"
            "hid_generic"
            "9p"
            "9pnet_virtio"
          ];

          security.tpm2.enable = true;
          security.polkit.enable = true;
          security.polkit.extraConfig = builtins.readFile ../packaging/polkit/50-passkey-tpm-fprintd.rules;

          services.dbus.enable = true;
          services.dbus.implementation = "dbus";
          services.dbus.packages = [ dbusConfigPkg ];

          services.udev.extraRules = builtins.readFile ../packaging/udev/70-passkey-tpm-uhid.rules;

          services.fprintd.enable = true;
          services.fprintd.enablePam = false;
          systemd.services.fprintd = {
            environment.FP_VIRTUAL_DEVICE = "/run/fprintd-virtual.sock";
            serviceConfig.ReadWritePaths = [ "/run" ];
          };

          users.groups.passkey-tpm = { };
          users.groups.alice = { };
          users.groups.bob = { };
          users.users.passkey-tpm = {
            isSystemUser = true;
            group = "passkey-tpm";
            extraGroups = [ "tss" ];
            shell = "/sbin/nologin";
          };
          users.users.alice = {
            isNormalUser = true;
            uid = 1001;
            group = "alice";
            createHome = true;
            initialHashedPassword = "";
          };
          users.users.bob = {
            isNormalUser = true;
            uid = 1002;
            group = "bob";
            createHome = true;
            initialHashedPassword = "";
          };

          programs.nix-ld.enable = true;
          programs.nix-ld.libraries = with pkgs; [
            tpm2-tss
            stdenv.cc.cc
            openssl
            zlib
            glib
          ];

          environment.systemPackages = with pkgs; [
            e2ePython
            libfido2
            tpm2-tools
            fprintd
            acl
            kbd
            util-linux
            systemd
            patchelf
            gnugrep
            coreutils
            bash
          ];

          systemd.services.passkey-tpm-stage = {
            description = "Stage passkey-tpm binaries and packaging files from 9p share";
            wantedBy = [ "multi-user.target" ];
            after = [
              "mnt-workspace.mount"
              "mnt-targetrelease.mount"
              "report.mount"
              "dbus.service"
              "systemd-logind.service"
            ];
            requires = [
              "mnt-workspace.mount"
              "mnt-targetrelease.mount"
              "report.mount"
            ];
            before = [
              "fprintd.service"
              "passkey-tpm-e2e.service"
            ];
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              ExecStart = stageScript;
            };
          };

          systemd.services."serial-getty@ttyS0".enable = false;
          systemd.services."getty@" = {
            serviceConfig.ExecStart = lib.mkForce [ ];
            serviceConfig.Type = "simple";
          };

          systemd.services.passkey-tpm-e2e = {
            description = "Run passkey-tpm VM end-to-end pytest suite";
            wantedBy = [ "multi-user.target" ];
            after = [
              "passkey-tpm-stage.service"
              "systemd-user-sessions.service"
              "systemd-logind.service"
              "polkit.service"
              "dbus.service"
              "fprintd.service"
            ];
            requires = [ "passkey-tpm-stage.service" ];
            serviceConfig = {
              Type = "oneshot";
              StandardOutput = "journal+console";
              StandardError = "journal+console";
              ExecStart = runE2eScript;
            };
          };
        }
      )
    ];
  };

  vmRunner = hostPkgs.writeShellApplication {
    name = "passkey-tpm-vm-e2e";
    runtimeInputs = [
      hostPkgs.coreutils
      hostPkgs.gnugrep
      hostPkgs.pkg-config
      rustDispatcher
    ];
    text = ''
      set -euo pipefail

      build=1
      timeout_s=900
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --no-build) build=0; shift ;;
          --timeout) timeout_s="$2"; shift 2 ;;
          *) echo "unknown argument: $1 (supported: --no-build, --timeout SECONDS)" >&2; exit 2 ;;
        esac
      done

      ws="$(pwd)"
      if [[ ! -f "$ws/Cargo.toml" || ! -d "$ws/tests/vm/e2e" ]]; then
        echo "run passkey-tpm-vm-e2e from the passkey-tpm repository root" >&2
        exit 2
      fi

      target_dir="''${CARGO_TARGET_DIR:-$ws/target}"
      if [[ "$build" -eq 1 ]]; then
        echo "== building release binaries for VM e2e"
        PKG_CONFIG_PATH="${hostPkgs.tpm2-tss.dev}/lib/pkgconfig:''${PKG_CONFIG_PATH:-}" \
        LIBRARY_PATH="${hostPkgs.tpm2-tss}/lib:''${LIBRARY_PATH:-}" \
          cargo build --release --locked \
            -p passkey-tpm-uvd \
            -p passkey-tpm-agent \
            -p passkey-tpm-cli \
            -p passkey-tpm-tray
      fi

      bin_dir="$target_dir/release"
      for b in passkey-tpm-uvd passkey-tpm-agent passkey-tpm; do
        if [[ ! -x "$bin_dir/$b" ]]; then
          echo "missing built binary $bin_dir/$b" >&2
          exit 1
        fi
      done

      report_dir="$target_dir/vm/report"
      rm -rf "$report_dir"
      mkdir -p "$report_dir"

      vm_state="$(mktemp -d -t passkey-tpm-vm-XXXXXX)"
      trap 'kill "$(cat "$vm_state/swtpm/pid" 2>/dev/null)" 2>/dev/null || true; rm -rf "$vm_state"' EXIT

      export PASSKEY_TPM_WORKSPACE="$ws"
      export PASSKEY_TPM_BIN_DIR="$bin_dir"
      export PASSKEY_TPM_REPORT_DIR="$report_dir"
      export NIX_DISK_IMAGE="$vm_state/nixos.qcow2"
      export NIX_SWTPM_DIR="$vm_state/swtpm"
      export TMPDIR="$vm_state"

      console_log="$report_dir/console.log"
      echo "== booting rootless NixOS QEMU + swtpm + virtual-fprintd VM (timeout=''${timeout_s}s)"
      set +e
      timeout --foreground "$timeout_s" "${vmSystem.config.system.build.vm}/bin/run-passkey-tpm-e2e-vm" \
        2>&1 | tee "$console_log"
      vm_rc=$?
      set -e

      if grep -q "PASSKEY_TPM_E2E_RESULT=PASS" "$console_log"; then
        echo "== VM E2E PASSED (report: $report_dir/junit.xml, $report_dir/report.html)"
        exit 0
      fi

      echo "== VM E2E FAILED (vm_rc=$vm_rc, report: $report_dir)" >&2
      exit 1
    '';
  };
in
{
  inherit vmSystem vmRunner;
}
