import Link from "next/link";
import {
  EyeOff,
  Globe,
  KeyRound,
  Laptop,
  ListFilter,
  PanelTop,
  RefreshCw,
  Route,
  ServerOff,
  ShieldCheck,
  Split,
  Terminal,
  Waypoints,
} from "lucide-react";
import { buttonVariants } from "@bpvpn/ui/components/button";
import { AppPreview } from "@/components/app-preview";
import { RulesPreview } from "@/components/rules-preview";
import { CodeBlock } from "@/components/code-block";
import { Lead, Section, SectionTitle } from "@/components/section";
import { DownloadButton } from "@/components/download-button";

const ICON = { className: "size-[18px] text-accent-text", strokeWidth: 1.75, "aria-hidden": true } as const;

const precedence = [
  { title: "VPN 서버와의 연결", body: "vpn.postech.ac.kr로 가는 연결은 언제나 기존 네트워크를 사용합니다." },
  { title: "제외 규칙", body: "일치하면 직접 연결합니다. 기본 규칙보다도 우선합니다." },
  { title: "포함 규칙", body: "일치하면 VPN을 사용합니다." },
  { title: "나머지", body: "어느 규칙에도 해당하지 않으면 직접 연결합니다." },
];

const features = [
  {
    icon: Route,
    title: "선택적 라우팅이 기본",
    body: "141.223.0.0/16과 *.postech.ac.kr만 VPN으로 보냅니다. 영상 통화나 다운로드는 학교 네트워크를 거치지 않습니다.",
  },
  {
    icon: Globe,
    title: "필요할 때는 전체 터널",
    body: "모든 트래픽을 학교 네트워크로 보낼 수 있습니다. 분할 규칙은 지워지지 않고 그대로 보존됩니다.",
  },
  {
    icon: ListFilter,
    title: "도메인과 CIDR 규칙",
    body: "정확한 도메인, *.example.com 형태의 와일드카드, IPv4와 IPv6 대역을 포함하거나 제외합니다.",
  },
  {
    icon: ShieldCheck,
    title: "HEMOS 로그인",
    body: "HEMOS 아이디와 비밀번호로 로그인합니다. 공식 로그인 페이지를 브라우저에서 열어, 쓰던 비밀번호 관리자로 로그인할 수도 있습니다.",
  },
  {
    icon: KeyRound,
    title: "운영체제 키체인",
    body: "비밀번호는 기본적으로 저장하지 않습니다. 원할 때만 운영체제의 자격 증명 저장소에 보관하며, Android에서는 Keystore 키로 암호화합니다.",
  },
  {
    icon: RefreshCw,
    title: "자동 재연결",
    body: "네트워크가 바뀌거나 절전 모드에서 돌아오면 세션을 다시 연결하고 라우팅을 복구합니다.",
  },
  {
    icon: PanelTop,
    title: "시스템 트레이",
    body: "창을 닫아도 트레이에서 연결 상태를 확인하고 연결, 해제, 터널 방식을 바꿀 수 있습니다.",
  },
  {
    icon: Terminal,
    title: "CLI와 헤드리스",
    body: "pvpn 명령으로 같은 설정과 규칙을 사용합니다. 화면이 없는 서버에서도 동작합니다.",
  },
  {
    icon: Laptop,
    title: "Windows, macOS, Linux, Android",
    body: "Tauri와 Rust로 만든 가벼운 앱입니다. VPN 연결은 데스크톱에서는 OpenConnect가, Android에서는 내장 Rust 터널이 담당합니다.",
  },
];

const privacy = [
  {
    icon: ServerOff,
    title: "추가 서버 없음",
    body: "인증과 터널 트래픽은 학교 서버와 직접 주고받습니다. 이 프로젝트는 VPN 서버, 프록시, 중계 서버, 인증 서비스를 운영하지 않습니다.",
  },
  {
    icon: EyeOff,
    title: "텔레메트리 없음",
    body: "사용 기록, 오류 보고, 분석 데이터를 수집하거나 전송하지 않습니다. 업데이트 확인도 아직 하지 않습니다.",
  },
  {
    icon: Split,
    title: "권한 분리",
    body: "데스크톱에서는 로그인을 사용자 권한의 앱에서 처리하고, 라우팅과 DNS 설정은 별도의 로컬 서비스가 맡습니다. 비밀번호와 세션 쿠키는 명령줄 인자로 전달하지 않습니다.",
  },
  {
    icon: Waypoints,
    title: "서버 정책 존중",
    body: "인증서 검증, 엔드포인트 검사, 관리자가 정한 정책을 우회하지 않습니다. 지원할 수 없는 정책이면 연결하지 않고 이유를 알려 줍니다.",
  },
];

const faq = [
  {
    q: "학교 공식 앱인가요?",
    a: "아니요. POSTECH과 제휴하거나 보증을 받지 않은 독립 오픈소스 프로젝트입니다. 학교가 안내하는 공식 클라이언트는 VPN 웹사이트에서 받을 수 있는 BIG-IP Edge Client입니다.",
  },
  {
    q: "어떤 서버에 연결되나요?",
    a: "학교가 운영하는 기존 VPN 서버인 vpn.postech.ac.kr에만 연결합니다. 이 서버는 F5 BIG-IP APM을 사용합니다. 데스크톱 앱은 OpenConnect의 F5 프로토콜 지원으로, Android 앱은 같은 프로토콜을 직접 구현한 내장 터널로 접속합니다.",
  },
  {
    q: "비밀번호는 어디에 저장되나요?",
    a: "기본적으로 저장하지 않습니다. 로그인 창에서 비밀번호 기억을 선택한 경우에만 macOS 키체인, Windows 자격 증명 관리자, Linux Secret Service, Android Keystore에 보관하며, 설정에서 언제든 지울 수 있습니다.",
  },
  {
    q: "일부 사이트가 도메인 규칙대로 연결되지 않아요.",
    a: "브라우저가 DNS over HTTPS를 사용하면 시스템 DNS를 거치지 않아 도메인 규칙을 적용할 수 없습니다. 이때는 브라우저의 보안 DNS를 끄거나 CIDR 규칙을 사용하세요. 또한 CDN처럼 여러 도메인이 같은 IP를 공유하면 IP 단위로는 구분할 수 없어, 포함 규칙의 트래픽을 보호하는 쪽으로 처리하고 진단 화면에 표시합니다.",
  },
  {
    q: "Android 앱은 무엇이 다른가요?",
    a: "Android는 VPN 앱을 한 번에 하나만 켤 수 있어 Tailscale 같은 다른 VPN과 함께 쓸 수 없습니다. 연결된 동안에는 모든 DNS 조회가 학교 DNS 서버로 갑니다. 도메인 규칙은 연결할 때 한 번 주소로 바꿔 적용하므로 *.example.com 같은 와일드카드 규칙은 지원하지 않으며, 규칙을 바꾸면 다음 연결부터 적용됩니다.",
  },
  {
    q: "전체 터널은 언제 쓰나요?",
    a: "규칙으로 정하기 어려운 서비스가 학교 IP에서의 접속만 허용할 때 유용합니다. 전체 터널에서는 모든 트래픽이 학교 네트워크를 거치며, 분할 규칙은 보존되었다가 선택적 라우팅으로 돌아오면 다시 적용됩니다.",
  },
];

export default function HomePage() {
  return (
    <>
      <section aria-labelledby="hero-title" className="container-page pt-14 sm:pt-20">
        <div className="grid items-center gap-12 lg:grid-cols-[minmax(0,1fr)_360px] lg:gap-16">
          <div className="max-w-[560px]">
            <p className="text-[13px] font-medium text-accent-text">POSTECH VPN 비공식 클라이언트</p>
            <h1 id="hero-title" className="mt-4 text-[32px] leading-[40px] font-semibold text-foreground sm:text-[50px] sm:leading-[60px]">
              필요한 트래픽만
              <br />
              학교 네트워크로
            </h1>
            <p className="mt-5 text-base leading-[26px] text-muted-foreground">
              학교의 기존 VPN 서버 vpn.postech.ac.kr에 직접 연결하고, 캠퍼스로 가는 트래픽만 VPN으로 보냅니다. 나머지 인터넷은 평소처럼 바로 연결됩니다.
            </p>
            <div className="mt-8 flex flex-wrap items-center gap-2.5">
              <DownloadButton />
              <Link href="/docs/build/" className={buttonVariants({ variant: "outline", size: "lg" })}>
                소스에서 빌드하기
              </Link>
            </div>
            <p className="mt-5 text-xs text-muted-foreground">Windows · macOS · Linux · Android · Apache-2.0</p>
          </div>
          <AppPreview className="mx-auto lg:mx-0" />
        </div>
      </section>

      <Section id="routing">
        <div className="grid gap-12 lg:grid-cols-[minmax(0,1fr)_400px] lg:gap-16">
          <div>
            <SectionTitle id="routing">학교로 갈 것만 VPN으로</SectionTitle>
            <Lead>
              기본 규칙은 POSTECH의 IP 대역과 하위 도메인 두 가지뿐입니다. 규칙을 더하거나 빼서 어떤 트래픽이 학교를 거칠지 직접 정합니다.
            </Lead>
            <ol className="mt-8 flex flex-col border-t border-border">
              {precedence.map((p, i) => (
                <li key={p.title} className="flex gap-4 border-b border-border py-3.5">
                  <span className="w-4 shrink-0 text-[13px] font-medium text-faint-foreground tabular-nums">{i + 1}</span>
                  <div className="min-w-0">
                    <div className="text-sm font-medium">{p.title}</div>
                    <div className="mt-0.5 text-[13px] text-muted-foreground">{p.body}</div>
                  </div>
                </li>
              ))}
            </ol>
            <p className="mt-5 text-[13px] leading-[21px] text-muted-foreground">
              <code className="font-mono text-[12.5px] text-foreground">*.postech.ac.kr</code>는 하위 도메인만 뜻합니다.{" "}
              <code className="font-mono text-[12.5px] text-foreground">postech.ac.kr</code> 자체는 주소가 141.223.0.0/16에 속할 때 VPN을 사용합니다. 데스크톱에서는
              규칙을 바꾸면 재연결 없이 바로 적용됩니다.
            </p>
          </div>
          <div className="lg:pt-1">
            <RulesPreview />
          </div>
        </div>
      </Section>

      <Section id="features">
        <SectionTitle id="features">기능</SectionTitle>
        <ul className="mt-10 grid gap-x-10 gap-y-9 sm:grid-cols-2 lg:grid-cols-3">
          {features.map(({ icon: Icon, title, body }) => (
            <li key={title} className="flex flex-col gap-2">
              <Icon {...ICON} />
              <h3 className="text-sm font-medium">{title}</h3>
              <p className="text-[13px] leading-[21px] text-muted-foreground">{body}</p>
            </li>
          ))}
        </ul>
      </Section>

      <Section id="cli">
        <div className="grid gap-10 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)] lg:gap-16">
          <div>
            <SectionTitle id="cli">터미널에서도 똑같이</SectionTitle>
            <Lead>
              pvpn 명령은 데스크톱 앱과 같은 설정 파일과 규칙을 사용합니다. 특정 주소가 왜 VPN을 쓰는지, 혹은 쓰지 않는지도 확인할 수 있습니다.
            </Lead>
          </div>
          <CodeBlock
            label="pvpn 명령 예시"
            lines={[
              "# Sign in and connect",
              "pvpn connect",
              "pvpn status",
              "",
              "# Add routing rules",
              'pvpn rules add "*.example.com" --via vpn',
              "pvpn rules add example.postech.ac.kr --via direct",
              "",
              "# See which rule a destination matches",
              "pvpn explain library.postech.ac.kr",
              "",
              "pvpn disconnect",
            ]}
          />
        </div>
      </Section>

      <Section id="privacy">
        <SectionTitle id="privacy">학교 서버와 사용자 사이에 아무것도 두지 않습니다</SectionTitle>
        <ul className="mt-10 grid gap-x-10 gap-y-9 sm:grid-cols-2">
          {privacy.map(({ icon: Icon, title, body }) => (
            <li key={title} className="flex gap-3.5">
              <Icon {...ICON} className="mt-0.5 size-[18px] shrink-0 text-accent-text" />
              <div>
                <h3 className="text-sm font-medium">{title}</h3>
                <p className="mt-1.5 text-[13px] leading-[21px] text-muted-foreground">{body}</p>
              </div>
            </li>
          ))}
        </ul>
      </Section>

      <Section id="faq" className="pt-20">
        <SectionTitle id="faq">자주 묻는 질문</SectionTitle>
        <div className="mt-8 max-w-[760px] border-t border-border">
          {faq.map((item) => (
            <details key={item.q} className="group border-b border-border">
              <summary className="flex cursor-pointer list-none items-center justify-between gap-4 rounded-sm py-4 text-sm font-medium [&::-webkit-details-marker]:hidden">
                {item.q}
                <span
                  aria-hidden
                  className="relative size-3 shrink-0 text-muted-foreground before:absolute before:top-1/2 before:left-0 before:h-px before:w-3 before:bg-current after:absolute after:top-0 after:left-1/2 after:h-3 after:w-px after:bg-current after:transition-transform after:duration-150 group-open:after:scale-y-0"
                />
              </summary>
              <p className="max-w-[680px] pb-5 text-[13px] leading-[22px] text-muted-foreground">{item.a}</p>
            </details>
          ))}
        </div>
      </Section>
    </>
  );
}
