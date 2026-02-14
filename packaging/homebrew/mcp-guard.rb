class McpGuard < Formula
  desc "Secure MCP proxy with policy enforcement and audit logging"
  homepage "https://github.com/kgeg401/mcp-guard"
  version "0.1.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/kgeg401/mcp-guard/releases/download/v0.1.0/mcp-guard-darwin-arm64"
      sha256 "REPLACE_ME"
    else
      url "https://github.com/kgeg401/mcp-guard/releases/download/v0.1.0/mcp-guard-darwin-amd64"
      sha256 "REPLACE_ME"
    end
  end

  on_linux do
    url "https://github.com/kgeg401/mcp-guard/releases/download/v0.1.0/mcp-guard-linux-amd64"
    sha256 "REPLACE_ME"
  end

  def install
    bin.install "mcp-guard"
  end
end
