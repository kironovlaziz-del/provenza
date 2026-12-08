/**
 * The two drawings of the white paper (components/WhitePaper.tsx): how the
 * parts of a Provenza installation connect, and the path of one tool call.
 * Plain SVG; colours come from classes in app/whitepaper/whitepaper.css, so
 * the same drawing reads on the dark page and in the light printed PDF.
 */

type BoxProps = { x: number; y: number; w: number; h?: number; main?: boolean };

function Box({ x, y, w, h = 52, main = false }: BoxProps) {
  return <rect className={main ? "wp-box wp-box-main" : "wp-box"} x={x} y={y} width={w} height={h} rx="8" />;
}

function Zone({ x, y, w, h }: { x: number; y: number; w: number; h: number }) {
  return <rect className="wp-zone" x={x} y={y} width={w} height={h} rx="8" />;
}

/** A box with a name and one line under it. */
function Labelled({ x, y, w, name, body, main = false }: { x: number; y: number; w: number; name: string; body: string; main?: boolean }) {
  return (
    <g>
      <Box x={x} y={y} w={w} main={main} />
      <text className="wp-t wp-strong" x={x + 12} y={y + 21}>{name}</text>
      <text className={main ? "wp-t wp-small" : "wp-q wp-small"} x={x + 12} y={y + 38}>{body}</text>
    </g>
  );
}

function Arrow({ id }: { id: string }) {
  return (
    <defs>
      <marker id={id} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path className="wp-head" d="M0 0L10 5L0 10z" />
      </marker>
    </defs>
  );
}

export function ArchitectureDiagram() {
  const end = "url(#wp-arch-arrow)";
  return (
    <svg className="wp-svg" viewBox="0 0 760 452" role="img"
      aria-label="Provenza decides on its own server; enforcement sits next to the agents">
      <Arrow id="wp-arch-arrow" />
      <g><Zone x={24} y={36} w={232} h={244} /><text className="wp-q wp-strong" x={40} y={58}>Where agents run</text></g>
      <g><Zone x={24} y={304} w={232} h={124} /><text className="wp-q wp-strong" x={40} y={326}>Employees’ devices</text></g>
      <g><Zone x={288} y={36} w={200} h={392} /><text className="wp-q wp-strong" x={304} y={58}>Provenza server</text></g>
      <g><Zone x={520} y={36} w={216} h={392} /><text className="wp-q wp-strong" x={536} y={58}>Outside services</text></g>
      <g className="wp-edge">
        <path d="M240 102H304" markerEnd={end} />
        <path d="M288 170H240" markerEnd={end} />
        <path d="M288 238H240" markerEnd={end} />
        <path d="M240 370H288" markerEnd={end} />
        <path d="M472 170H536" markerEnd={end} />
        <path d="M504 170V102H536" markerEnd={end} />
        <path d="M504 170V238H536" markerEnd={end} />
        <path d="M472 306H536" markerEnd={end} />
        <path d="M488 374H536" markerEnd={end} />
      </g>
      <text className="wp-q wp-small" x={272} y={94} textAnchor="middle">check</text>
      <Labelled x={40} y={76} w={200} name="Agent + SDK" body="asks before each tool call" />
      <Labelled x={40} y={144} w={200} name="Egress proxy" body="follows the signed policy" />
      <Labelled x={40} y={212} w={200} name="Egress sensor" body="kernel rules on Linux" />
      <Labelled x={40} y={344} w={200} name="Collectors" body="endpoint agent, extension" />
      <Labelled x={304} y={76} w={168} name="API and gateways" body="decides every check" main />
      <Labelled x={304} y={144} w={168} name="Worker" body="signs checkpoints" />
      <Labelled x={304} y={212} w={168} name="Audit log" body="append-only, chained" />
      <Labelled x={304} y={280} w={168} name="Console" body="approve, sign policy" />
      <Labelled x={536} y={76} w={184} name="Sigstore Rekor" body="public checkpoint log" />
      <Labelled x={536} y={144} w={184} name="S3 Object Lock" body="optional copy" />
      <Labelled x={536} y={212} w={184} name="RFC 3161 time-stamps" body="optional" />
      <Labelled x={536} y={280} w={184} name="Identity provider" body="OIDC sign-in, SCIM" />
      <Labelled x={536} y={348} w={184} name="SIEM, OpenTelemetry" body="metadata export" />
    </svg>
  );
}

export function ToolCallDiagram() {
  const end = "url(#wp-call-arrow)";
  const center = (x: number, y: number, w: number, label: string, strong = false) => (
    <g>
      <Box x={x} y={y} w={w} h={40} />
      <text className={strong ? "wp-t wp-strong" : "wp-t"} x={x + w / 2} y={y + 24} textAnchor="middle">{label}</text>
    </g>
  );
  return (
    <svg className="wp-svg" viewBox="0 0 760 320" role="img"
      aria-label="Every tool call is decided before it runs, and every decision is recorded">
      <Arrow id="wp-call-arrow" />
      <g className="wp-edge">
        <path d="M168 110H200" markerEnd={end} />
        <path d="M344 110H376" markerEnd={end} />
        <path d="M360 110V42H376" markerEnd={end} />
        <path d="M360 110V178H376" markerEnd={end} />
        <path d="M520 42H552" markerEnd={end} />
        <path d="M520 110H552" markerEnd={end} />
        <path d="M644 82V62" markerEnd={end} />
        <path d="M520 178H552" markerEnd={end} />
        <path d="M272 134V240" markerEnd={end} />
        <path d="M440 268H496" markerEnd={end} />
      </g>
      <Labelled x={24} y={82} w={144} name="Agent" body="signs its request" />
      <Labelled x={200} y={82} w={144} name="Policy check" body="signed release" main />
      {center(376, 22, 144, "Allowed")}
      {center(376, 90, 144, "Held for a person")}
      {center(376, 158, 144, "Refused")}
      {center(552, 22, 184, "Tool runs", true)}
      <Labelled x={552} y={82} w={184} name="Approver’s passkey" body="bound to this exact call" />
      {center(552, 158, 184, "Nothing runs")}
      <text className="wp-q wp-small" x={264} y={194} textAnchor="end">every decision recorded</text>
      <Labelled x={200} y={240} w={240} name="Audit log" body="signed, hash-chained, append-only" />
      <Labelled x={496} y={240} w={240} name="Sigstore Rekor" body="checkpoints, hourly by default" />
    </svg>
  );
}
