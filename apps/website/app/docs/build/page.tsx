import type { Metadata } from "next";
import { CodeBlock } from "@/components/code-block";
import { H2, InlineCode, P, PageHeader } from "@/components/prose";

export const metadata: Metadata = {
  title: "소스에서 빌드하기",
  description: "Better POSTECH VPN 데스크톱 앱, Android 앱, pvpn CLI를 소스 코드에서 빌드하는 방법",
};

const platforms: { name: string; items: string[]; command?: string[] }[] = [
  {
    name: "Linux",
    items: ["build-essential, pkg-config", "libwebkit2gtk-4.1-dev, libayatana-appindicator3-dev, librsvg2-dev, libssl-dev", "openconnect"],
    command: ["sudo apt install build-essential pkg-config \\", "  libwebkit2gtk-4.1-dev libayatana-appindicator3-dev \\", "  librsvg2-dev libssl-dev openconnect"],
  },
  {
    name: "macOS",
    items: ["Xcode Command Line Tools", "OpenConnect (Homebrew)"],
    command: ["xcode-select --install", "brew install openconnect"],
  },
  {
    name: "Windows",
    items: ["Visual Studio Build Tools (C++ 데스크톱 개발)", "WebView2 런타임 (Windows 11에는 기본 포함)", "Windows용 OpenConnect"],
  },
];

export default function BuildPage() {
  return (
    <article className="container-page max-w-[760px]">
      <PageHeader
        title="소스에서 빌드하기"
        description="설치 파일은 GitHub 릴리스에서 받을 수 있습니다. 직접 빌드하려면 아래 순서를 따르세요."
      />

      <H2>필요한 도구</H2>
      <ul className="mt-4 flex flex-col gap-2 text-sm leading-6">
        <li>
          <span className="font-medium">Volta</span>
          <span className="text-muted-foreground"> — 저장소에 고정된 Node.js와 pnpm 버전을 자동으로 사용합니다.</span>
        </li>
        <li>
          <span className="font-medium">Rust stable</span>
          <span className="text-muted-foreground"> — rustup으로 설치합니다. 저장소의 rust-toolchain.toml을 따릅니다.</span>
        </li>
        <li>
          <span className="font-medium">OpenConnect 9 이상</span>
          <span className="text-muted-foreground"> — 데스크톱에서 F5 프로토콜로 학교 VPN 서버에 연결하는 엔진입니다. Android 앱에는 필요하지 않습니다.</span>
        </li>
      </ul>

      <H2>플랫폼별 준비</H2>
      <div className="mt-4 flex flex-col border-t border-border">
        {platforms.map((p) => (
          <section key={p.name} aria-label={p.name} className="border-b border-border py-5">
            <h3 className="text-sm font-medium">{p.name}</h3>
            <ul className="mt-2 list-disc pl-5 text-[13px] leading-[22px] text-muted-foreground marker:text-faint-foreground">
              {p.items.map((i) => (
                <li key={i}>{i}</li>
              ))}
            </ul>
            {p.command && <CodeBlock className="mt-3" label={`${p.name} 준비 명령`} lines={p.command} />}
          </section>
        ))}
      </div>

      <H2>빌드</H2>
      <P>저장소를 내려받은 뒤 루트 디렉터리에서 실행합니다.</P>
      <CodeBlock
        className="mt-4"
        label="빌드 명령"
        lines={["# 의존성 설치", "pnpm install", "", "# 데스크톱 앱 (설치 파일은 apps/desktop/src-tauri/target/release/bundle)", "pnpm build:desktop", "", "# CLI만 빌드", "cargo build -p pvpn-cli --release"]}
      />

      <H2>Android</H2>
      <P>
        Android SDK와 NDK, JDK 21이 필요합니다. Android 앱은 OpenConnect 대신 내장 Rust 터널을 쓰며, 별도의 네트워크 서비스 없이 Android의 VPN 기능으로 연결합니다.
      </P>
      <CodeBlock
        className="mt-4"
        label="Android 빌드 명령"
        lines={[
          "rustup target add aarch64-linux-android",
          "export NDK_HOME=$ANDROID_HOME/ndk/<버전>",
          "",
          "# 디버그 APK (apps/desktop/src-tauri/gen/android/app/build/outputs/apk)",
          "pnpm --filter @bpvpn/desktop tauri android build --debug --apk --target aarch64",
        ]}
      />

      <H2>네트워크 서비스</H2>
      <P>
        데스크톱에서 라우팅과 DNS를 바꾸려면 관리자 권한이 필요합니다. 그래서 로그인은 사용자 권한의 앱이 처리하고, 네트워크 설정은 별도의 로컬 서비스가 맡습니다. 서비스가 실행 중이 아니면 앱에 네트워크 서비스를 사용할 수 없다는 안내가 표시됩니다.
      </P>
      <P>
        비밀번호와 세션 쿠키는 명령줄 인자로 전달하지 않습니다. 설정 파일은 사용자 설정 디렉터리의 <InlineCode>config.toml</InlineCode>에 저장됩니다.
      </P>

      <H2>테스트</H2>
      <CodeBlock className="mt-4" label="테스트 명령" lines={["cargo test --workspace", "pnpm test", "pnpm test:e2e"]} />
    </article>
  );
}
