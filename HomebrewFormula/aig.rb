class Aig < Formula
  desc "Masks secrets and personal data before they reach AI tools"
  homepage "https://github.com/jonibekk/aig"
  license "AGPL-3.0-only"

  on_macos do
    on_arm do
      url "https://github.com/jonibekk/aig/releases/download/v0.7.4/aig-macos-arm64"
      sha256 "2d3ad5b18187e785f5605042b4060ae6c5da69b44fe2d56ee4234b522071ea11"
    end
    on_intel do
      url "https://github.com/jonibekk/aig/releases/download/v0.7.4/aig-macos-x86_64"
      sha256 "e97f1ef33a67c9a41541980bb0808bbfd28e9861d91dda7be7da090ef32499a8"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/jonibekk/aig/releases/download/v0.7.4/aig-linux-arm64"
      sha256 "9aaa7dc6988ebee5d8ebd9ace02649d254a345c90a4e082173c82e1f73fd4ab4"
    end
    on_intel do
      url "https://github.com/jonibekk/aig/releases/download/v0.7.4/aig-linux-x86_64"
      sha256 "9e7d78e20b904aa10e317c106ea922b5df298545c4699da1fc767be48727135b"
    end
  end

  # Install the downloaded binary as the aig command
  def install
    bin.install Dir["aig-*"].first => "aig"
  end

  # Tell the user to run aig install after
  def caveats
    <<~EOS
      Run this once to set up the certificate, proxy routing and background service:
        aig install

      After `brew upgrade aig`, run `aig install` again to restart the service
      on the new version. Your certificate is kept, so there is no new prompt.
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/aig --version")
  end
end
