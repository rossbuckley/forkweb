class Forkweb < Formula
  desc "Mount Merkle-verified compute state from any URL over zero-sudo NFSv3"
  homepage "https://github.com/rossbuckley/forkweb"
  version "0.1.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/rossbuckley/forkweb/releases/download/v#{version}/forkweb-darwin-arm64.tar.gz"
      sha256 "REPLACE_WITH_DARWIN_ARM64_SHA256"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/rossbuckley/forkweb/releases/download/v#{version}/forkweb-linux-x86_64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_X86_64_SHA256"
    end
    on_arm do
      url "https://github.com/rossbuckley/forkweb/releases/download/v#{version}/forkweb-linux-arm64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_ARM64_SHA256"
    end
  end

  def install
    bin.install "forkweb"
  end

  test do
    assert_match "URL-addressable live compute state", shell_output("#{bin}/forkweb --help")
  end
end
