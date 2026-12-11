class AutoreCli < Formula
  desc "Bounded static reverse engineering for analysts and AI agents"
  homepage "https://github.com/timwhitez/AutoRE-CLI"
  version "0.1.16"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.16/AutoRE-CLI-0.1.16-macos-arm64.tar.gz"
      sha256 "4cff211d612effcab0c1d88e70207008fb6d208c94c48dbafc4a38e907ac98d7"
    else
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.16/AutoRE-CLI-0.1.16-macos-x86_64.tar.gz"
      sha256 "fa373e1926adcdbf20fdfa1bdffc6878fecaf0ec5ef7afeecc075e1f43ce6f79"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.16/AutoRE-CLI-0.1.16-linux-arm64.tar.gz"
      sha256 "0075a5b8ac999c9757b6331649644753637c1f272122b10b1422afdaae7e2457"
    elsif Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/timwhitez/AutoRE-CLI/releases/download/v0.1.16/AutoRE-CLI-0.1.16-linux-x86_64.tar.gz"
      sha256 "6ab4d3a1691ad3a1a84786ae20e87c69028327987ef495624a8cbbb5b6747e5d"
    else
      odie "AutoRE-CLI has no release for this Linux architecture"
    end
  end

  def install
    binary = if OS.mac?
      Hardware::CPU.arm? ? "bin/macos-arm64/auto-re-cli" : "bin/macos-x86_64/auto-re-cli"
    elsif Hardware::CPU.arm?
      "bin/linux-arm64/auto-re-cli"
    else
      "bin/linux-x86_64/auto-re-cli"
    end
    bin.install binary => "auto-re-cli"
  end

  test do
    assert_equal "auto-re-cli #{version}", shell_output("#{bin}/auto-re-cli --version").strip
  end
end
