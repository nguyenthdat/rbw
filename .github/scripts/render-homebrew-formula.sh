#!/bin/sh
# Prints the Homebrew formula for one rbw release (Formula/rbw.rb in bitbytelabio/homebrew-tap).
# The release job runs it after publishing; the shas are the first field of each
# `rbw-<target>.tar.gz.sha256`. Linux uses the static musl tarballs (the gnu build needs
# glibc >= 2.39 and libudev):
#
#   .github/scripts/render-homebrew-formula.sh <version> <sha-macos-arm64> <sha-macos-x86_64> <sha-linux-arm64> <sha-linux-x86_64>
#
# URLs spell out the version: Homebrew scans the formula's version from them
# (`brew audit --strict` rejects a redundant `version` line).
set -eu

if [ "$#" -ne 5 ]; then
  echo "usage: $0 <version> <sha-macos-arm64> <sha-macos-x86_64> <sha-linux-arm64> <sha-linux-x86_64>" >&2
  exit 2
fi

sed -e "s/@VERSION@/$1/g" -e "s/@SHA_MACOS_ARM@/$2/" -e "s/@SHA_MACOS_INTEL@/$3/" \
  -e "s/@SHA_LINUX_ARM@/$4/" -e "s/@SHA_LINUX_INTEL@/$5/" <<'EOF'
class Rbw < Formula
  desc "Unofficial Bitwarden and Vaultwarden CLI with agent, Touch ID, FIDO2 and MCP"
  homepage "https://github.com/nguyenthdat/rbw"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    on_arm do
      url "https://github.com/nguyenthdat/rbw/releases/download/v@VERSION@/rbw-aarch64-apple-darwin.tar.gz"
      sha256 "@SHA_MACOS_ARM@"
    end
    on_intel do
      url "https://github.com/nguyenthdat/rbw/releases/download/v@VERSION@/rbw-x86_64-apple-darwin.tar.gz"
      sha256 "@SHA_MACOS_INTEL@"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/nguyenthdat/rbw/releases/download/v@VERSION@/rbw-aarch64-unknown-linux-musl.tar.gz"
      sha256 "@SHA_LINUX_ARM@"
    end
    on_intel do
      url "https://github.com/nguyenthdat/rbw/releases/download/v@VERSION@/rbw-x86_64-unknown-linux-musl.tar.gz"
      sha256 "@SHA_LINUX_INTEL@"
    end
  end

  def install
    bin.install "rbw", "rbw-agent"
    bash_completion.install "completion/bash" => "rbw"
    zsh_completion.install "completion/zsh" => "_rbw"
    fish_completion.install "completion/fish" => "rbw.fish"
  end

  def caveats
    <<~EOS
      Master password prompts need pinentry. On macOS:
        brew install pinentry-mac
        rbw config set pinentry pinentry-mac

      Upgrade with `brew upgrade rbw`; `rbw self update` refuses Homebrew installs.
    EOS
  end

  test do
    assert_equal "rbw #{version}", shell_output("#{bin}/rbw --version").strip
    assert_match "managed by Homebrew", shell_output("#{bin}/rbw self update 2>&1", 1)
  end
end
EOF
