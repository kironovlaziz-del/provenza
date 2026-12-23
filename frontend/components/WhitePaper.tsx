/**
 * The white paper at /whitepaper (app/whitepaper/page.tsx), on a server with
 * a public demo, like the welcome page. English only: it is a document, and
 * its PDF (docs/provenza-white-paper.pdf) holds the same text. Every fact in
 * it comes from the docs it links to; change both when a fact changes.
 * Styles: app/whitepaper/whitepaper.css (dark on screen, light when printed).
 */

import Link from "next/link";
import { Mark } from "@/components/Welcome";
import { ArchitectureDiagram, ToolCallDiagram } from "@/components/whitepaper/Diagrams";

const REPO = "https://github.com/kironovlaziz-del/provenza";
const DOCS = `${REPO}/blob/main/docs`;
/** The PDF lives in the repository, not in every server's image. */
export const PDF_PATH = "docs/provenza-white-paper.pdf";
export const PDF_URL = `${REPO}/raw/main/${PDF_PATH}`;

export function WhitePaper() {
  return (
    <div className="wl wp">
      <header className="wl-header wp-noprint">
        <div className="wl-wrap wl-bar">
          <Link className="wl-brand" href="/" aria-label="Provenza"><Mark /><span>provenza</span></Link>
          <nav className="wl-nav">
            <Link className="wl-plain" href="/">Home</Link>
            <a className="wl-plain wp-hide-sm" href={`${DOCS}/README.md`}>Docs</a>
            <a className="wl-plain wp-hide-sm" href={REPO}>GitHub</a>
            <a className="wl-btn wl-btn-white wl-btn-sm" href={PDF_URL}>Download PDF</a>
          </nav>
        </div>
      </header>

      <article className="wp-article">
        <p className="wl-eyebrow">White paper · December 2026</p>
        <h1>Governing AI agents you can prove</h1>
        <p className="wp-lead">
          How Provenza finds the AI in an organisation, controls what each agent may do from outside the agent,
          and proves who allowed every action.
        </p>

        <h2>1. Executive summary</h2>
        <p>
          AI agents now act inside companies: they read mail, query databases, call APIs and change records. Most
          organisations cannot say which agents they run, what each one may do, or who allowed a given action. When
          something goes wrong, the only record is usually kept by the system that did it.
        </p>
        <p>Provenza is an open-source, self-hosted platform that closes this gap in three linked steps:</p>
        <ol>
          <li><strong>Discover.</strong> Find the AI tools and agents in use, including the ones nobody registered.</li>
          <li>
            <strong>Control from outside the agent.</strong> Check every tool call against a signed policy before it
            runs, at a gateway, a proxy or the Linux kernel, where the agent cannot see or rewrite the rule. Risky
            calls wait for a person; a kill switch stops one agent or all of them.
          </li>
          <li>
            <strong>Prove.</strong> Record every check in a signed, hash-chained audit log, publish its checkpoints to
            Sigstore Rekor, and give each action a signed proof of who allowed it. Anyone can verify these offline,
            without trusting the Provenza server.
          </li>
        </ol>
        <p>
          The platform runs on the organisation’s own server, under the Apache 2.0 licence, with no external SaaS. It
          maps its controls to nine frameworks, including the EU AI Act, GDPR, ISO/IEC 42001 and NIST AI RMF, and
          holds the OpenSSF Best Practices Silver badge and SLSA Build Level 3 releases.
        </p>

        <h2>2. The problem: the AI agent security gap</h2>
        <p>
          Agent adoption is moving faster than the controls around it. In F5’s 2026 State of Application Strategy
          report, 98% of organisations said they are preparing for agentic AI, and 88% reported at least one
          AI-related operational or security challenge [1]. The market has noticed: in 2026 one security vendor
          agreed to pay about $700 million for a company that governs AI agents, its third AI security acquisition
          in about 15 months [2].
        </p>
        <p>The gap has four parts.</p>
        <p>
          <strong>Agents nobody registered.</strong> The agents that worry a security team are rarely the ones in the
          inventory. A personal assistant connected to a mailbox, an agent started on a laptop, a browser extension
          with access to company data: control that starts from a registry only covers the agents someone already
          reported.
        </p>
        <p>
          <strong>Rules the agent can reach.</strong> An agent is driven by its goal. Block the direct path and it
          looks for another. A rule written in a prompt or enforced inside the agent’s own process can be ignored,
          reworded or bypassed by the same model it is meant to limit.
        </p>
        <p>
          <strong>Approvals that drift.</strong> “The agent may use email” and “the agent may send this message to
          this address, once” are different decisions. Broad, reusable permissions make it impossible to say
          afterwards what a person actually agreed to.
        </p>
        <p>
          <strong>Records nobody else can check.</strong> After an incident, a bank, a ministry or an auditor asks:
          who allowed this, under which policy, and can I verify it without trusting the system that recorded it?
          Logs that live only inside the vendor’s or the agent’s own system cannot answer the last part.
        </p>
        <p>
          Accountability does not move to the agent. An agent cannot be fined or called to a review; the people who
          admitted it and set its limits remain responsible. Governance has to make their decisions explicit,
          enforceable and provable.
        </p>

        <h2>3. Design principles</h2>
        <p>
          Provenza is built on six principles. Each answers one part of the gap above, and together they form one
          chain: discovery, control from outside the agent, and proof that holds up later.
        </p>
        <ol>
          <li>
            <strong>Discovery comes first.</strong> An endpoint agent (Linux, Windows, macOS), a browser extension,
            network discovery and imported DNS or proxy logs show which AI tools people and machines use. Control
            without discovery only covers the agents you were already shown.
          </li>
          <li>
            <strong>Enforce outside the agent.</strong> The decision is made by the Provenza server and enforced at a
            gateway, the egress proxy or the Linux kernel. Whatever the agent reports, these points refuse what the
            policy does not allow.
          </li>
          <li>
            <strong>Protect what matters, not everything.</strong> Listing every forbidden path does not work against
            a goal-driven agent. Money, keys, customer data and irreversible actions sit behind a check; the rest can
            run freely.
          </li>
          <li>
            <strong>A person’s decision is narrow and explicit.</strong> An approval is signed with the approver’s
            passkey and bound to the exact call they saw. Delegation never widens: a child agent receives a subset of
            its parent’s rights, within a depth limit, for no longer than the parent holds them.
          </li>
          <li>
            <strong>Evidence that does not depend on the server.</strong> Records are signed and hash-chained,
            checkpoints are published outside the server, and a standalone tool verifies them offline.
          </li>
          <li>
            <strong>Fail closed.</strong> If the egress proxy cannot reach Provenza for too long, it stops all traffic
            on its own rather than letting agents run without rules.
          </li>
        </ol>

        <h2>4. The Provenza architecture</h2>
        <p>
          Provenza has one decision point, the API server, and several enforcement points placed where agents act.
          The server decides; the enforcement points follow only the policy release that administrators signed, so
          even a compromised server cannot loosen what the proxy and the sensor enforce.
        </p>
        <h3>Components</h3>
        <div className="wp-table">
          <table>
            <thead><tr><th>Component</th><th>Where it runs</th><th>What it does</th></tr></thead>
            <tbody>
              <tr><td>API server</td><td>Provenza server</td><td>Holds inventory, policies, approvals, incidents and the audit log; decides every agent check; serves the MCP, A2A, HTTP tool and LLM gateways</td></tr>
              <tr><td>Worker and scheduler</td><td>Provenza server</td><td>Signs and publishes audit checkpoints, seals recorded actions, processes Shadow AI telemetry, exports OpenTelemetry</td></tr>
              <tr><td>Console</td><td>Provenza server, in a browser</td><td>Web interface for administrators, approvers, auditors and compliance officers</td></tr>
              <tr><td>PostgreSQL and Redis</td><td>Provenza server, internal network</td><td>Storage and queues; the audit log is append-only, enforced by database triggers</td></tr>
              <tr><td>Egress proxy</td><td>Next to agents</td><td>The agents’ only way out under egress lockdown; holds credentials for allowed routes; stops all traffic if Provenza is unreachable too long</td></tr>
              <tr><td>Egress sensor</td><td>Linux hosts running agents</td><td>Enforces network, file and program rules in the kernel (cgroup BPF, BPF LSM); freezes or kills an agent’s processes on a stop</td></tr>
              <tr><td>Endpoint agent and browser extension</td><td>Employees’ computers and browsers</td><td>Report which AI tools and sites are used (Shadow AI discovery)</td></tr>
              <tr><td>SDKs (Python, JavaScript, Go)</td><td>Inside an agent</td><td>Sign the agent’s checks and records; wrap LangChain, LangGraph, OpenAI Agents SDK, CrewAI and AutoGen in one line</td></tr>
              <tr><td>Offline verifier</td><td>Anywhere</td><td>Checks an exported audit log or a Proof of Authority without trusting the server</td></tr>
            </tbody>
          </table>
        </div>

        <h3>How the parts connect</h3>
        <figure>
          <ArchitectureDiagram />
          <figcaption>
            Provenza decides on its own server; enforcement sits next to the agents. Agents ask the API before
            acting; the egress proxy and the sensor enforce the signed policy even if an agent does not ask. Only
            checkpoints and metadata leave the server.
          </figcaption>
        </figure>

        <h3>How a tool call is checked</h3>
        <figure>
          <ToolCallDiagram />
          <figcaption>
            Every tool call is decided before it runs, and every decision is recorded. A held call runs only after
            an approver signs for exactly that call; an approval is spent once, within 60 minutes by default.
          </figcaption>
        </figure>

        <h3>Key mechanisms</h3>
        <ul>
          <li>
            <strong>One internal protocol.</strong> Every request, whether it arrives over REST, MCP or A2A, is
            translated into PVP, the Provenza Verification Protocol, before anything is decided; a request the input
            guard refuses never becomes a PVP message. The orchestrator understands only PVP, so identity, replay,
            rights, lifetime and policy are checked by the same code on every route. Receipts, Proof of Authority,
            TRACE records and the OpenTelemetry export are all produced from the same PVP records. Supporting a new
            protocol means writing an adapter, not a new set of checks. The <a href={`${DOCS}/pvp/spec.md`}>PVP
            specification</a> and its JSON schemas are public.
          </li>
          <li>
            <strong>Signed policy releases.</strong> Policies apply at organisation, team and agent level, and lower
            levels can only tighten. Administrators sign each release with their passkeys; loosening a signed policy
            needs a new release signed by the required quorum.
          </li>
          <li>
            <strong>Delegation that never widens.</strong> An agent may hand part of its rights to another agent. The
            server checks that the child’s rights are a subset of the parent’s, within a depth limit and no longer
            than the parent holds them.
          </li>
          <li>
            <strong>Kill switch and quarantine.</strong> An administrator stops one agent, a team, all agents or all
            AI traffic. An agent that keeps reaching past its limits is quarantined automatically, and lifting a stop
            requires a passkey-signed statement.
          </li>
          <li>
            <strong>Egress lockdown.</strong> Where it is on, the egress proxy is the agents’ only way out. It holds
            the credentials for allowed routes, so agents never see them, and it refuses everything if Provenza stays
            unreachable.
          </li>
          <li>
            <strong>Proof of Authority.</strong> For a single action, one file shows the whole chain behind it: the
            person who gave the task, the policy release in force, each delegation hop, the agent’s signed request,
            the approval and the checkpoint that seals it. A standalone tool verifies it offline.
          </li>
          <li>
            <strong>Agent Manifest.</strong> Each agent gets a signed manifest in the open AgenTrust Agent Manifest
            v0.2 format, naming its identity, approved tools and audit log; revocation follows a stop or retirement.
          </li>
        </ul>

        <h2>5. Compliance and standards</h2>
        <p>
          Provenza maps its controls and evidence to nine frameworks and builds its proofs on open standards, so an
          auditor can check them with tools that do not come from Provenza.
        </p>
        <h3>Frameworks on the Compliance page</h3>
        <p>
          The Compliance page checks each framework against what Provenza actually knows, marks what only a person
          can attest, and links each gap to its fix. A report for auditors is a frozen snapshot with a SHA-256
          fingerprint.
        </p>
        <div className="wp-table">
          <table>
            <thead><tr><th>Framework</th><th className="wp-num">Requirements checked</th><th>Examples of what Provenza supplies</th></tr></thead>
            <tbody>
              <tr><td>EU AI Act (Regulation 2024/1689)</td><td className="wp-num">19</td><td>Classification of every AI system (Art. 6), automatic recording of events (Art. 12), human oversight (Art. 14), deployer obligations (Art. 26), serious incidents (Art. 73)</td></tr>
              <tr><td>GDPR</td><td className="wp-num">9</td><td>Data minimisation, storage limitation, erasure on request, human intervention in automated decisions (Art. 22), records of processing (Art. 30)</td></tr>
              <tr><td>ISO/IEC 42001:2023</td><td className="wp-num">11</td><td>Annex A controls: inventory, policies, roles, incidents, audit trail</td></tr>
              <tr><td>NIST AI RMF (AI 100-1)</td><td className="wp-num">9</td><td>Govern, Map, Measure and Manage: named owners, classified systems, monitoring, containment, deactivation</td></tr>
              <tr><td>OWASP Top 10 for Agentic Applications</td><td className="wp-num">10</td><td>Tool allow-lists, argument rules, approvals, delegation limits</td></tr>
              <tr><td>OWASP Top 10 for LLM Applications 2025</td><td className="wp-num">10</td><td>Gateway controls, hidden-text checks in tool definitions, secrets kept out of agents</td></tr>
              <tr><td>MITRE ATLAS</td><td className="wp-num">10</td><td>Mapped mitigations for adversarial use of AI</td></tr>
              <tr><td>NIS2 (Art. 21, 23)</td><td className="wp-num">10</td><td>The parts that apply to AI systems: risk measures, incident handling</td></tr>
              <tr><td>DORA</td><td className="wp-num">9</td><td>The parts that apply to AI systems: ICT risk, third-party AI services, records</td></tr>
            </tbody>
          </table>
        </div>
        <p>Provenza supports compliance; it does not certify an organisation, and its view is not legal advice.</p>

        <h3>Open standards it builds on</h3>
        <ul>
          <li><strong>Sigstore Rekor</strong> for public, append-only publication of audit checkpoints; <strong>RFC 3161</strong> time-stamps and <strong>S3 Object Lock</strong> as options.</li>
          <li><strong>Ed25519</strong> signatures, with optional post-quantum <strong>ML-DSA-65</strong> keys for agents and the audit log.</li>
          <li><strong>WebAuthn passkeys</strong> for policy releases, approvals and tasks given by a person.</li>
          <li><strong>AgenTrust Agent Manifest v0.2</strong> for signed agent manifests that verify with the specification’s own SDK.</li>
          <li><strong>TRACE v0.2</strong> Trust Records, exported for a single action or a whole delegation chain and signed with the audit key.</li>
          <li><strong>Model Context Protocol (MCP)</strong> and <strong>A2A</strong> gateways; <strong>OpenTelemetry</strong> export with a fixed, tested set of attributes; <strong>OpenID Connect</strong> and <strong>SCIM</strong> for identity.</li>
        </ul>

        <h3>How the project itself is built</h3>
        <div className="wp-table">
          <table>
            <thead><tr><th>Signal</th><th>Status</th></tr></thead>
            <tbody>
              <tr><td>OpenSSF Best Practices</td><td>Silver</td></tr>
              <tr><td>OpenSSF Baseline</td><td>Level 2</td></tr>
              <tr><td>Release provenance</td><td>SLSA Build Level 3, signed with Sigstore</td></tr>
              <tr><td>Source archive</td><td>Reproducible from the release tag</td></tr>
              <tr><td>Archive and citation</td><td>Releases archived on Zenodo with a DOI, from v0.8.0</td></tr>
              <tr><td>Licence</td><td>Apache 2.0</td></tr>
            </tbody>
          </table>
        </div>

        <h2>6. Use cases</h2>
        <p>
          The scenarios below show how the same chain applies in different settings. They are illustrative, built
          from what the platform does today.
        </p>
        <div className="wp-table">
          <table>
            <thead><tr><th>Setting</th><th>The risk</th><th>How Provenza applies</th></tr></thead>
            <tbody>
              <tr><td>Financial services</td><td>A support agent issues refunds or payments; an auditor later asks who authorised each one</td><td>Reading order data runs freely; refunds are held for an approver, whose passkey signature is bound to the exact call. Proof of Authority gives the auditor one verifiable file per action. Evidence maps to DORA and the EU AI Act.</td></tr>
              <tr><td>Public sector</td><td>Citizen data must stay in the country and on the institution’s own servers</td><td>Provenza is self-hosted with no external SaaS; prompts and answers are never stored. Checkpoints published to Rekor contain only hashes, so outside parties can verify the log without seeing its contents.</td></tr>
              <tr><td>Engineering teams</td><td>Coding agents such as Claude Code or Cursor run with access to source code, cloud keys and production</td><td>Tool calls go through the MCP gateway. On Linux the egress sensor enforces in the kernel: it blocks reads of secrets such as ~/.ssh and ~/.aws, refuses any program the agent was not allowed to run and any file change outside the directories it may change. The kill switch stops one agent or all of them.</td></tr>
              <tr><td>IT and compliance</td><td>Staff use AI tools nobody approved, and the organisation cannot show regulators what is in use</td><td>The endpoint agent, browser extension and imported DNS or proxy logs build the AI inventory. The Compliance page shows each gap and links it to its fix.</td></tr>
              <tr><td>Multi-agent workflows</td><td>One agent hands work to another, and rights grow with each hop</td><td>Delegation is checked on the server: the child gets a subset of the parent’s rights, within a depth limit and for no longer than the parent holds them.</td></tr>
            </tbody>
          </table>
        </div>

        <h2>7. Why open source and self-hosted</h2>
        <p>
          A governance tool asks to be trusted with the most sensitive record an organisation keeps: what its AI did
          and who allowed it. Open code and self-hosting let that trust be checked rather than assumed.
        </p>
        <ul>
          <li><strong>Data stays in-house.</strong> Inventory, policies and the audit log live on the organisation’s own server. Only checkpoint hashes and, if configured, metadata exports leave it. This fits data-residency rules and institutions that cannot send agent activity to a vendor.</li>
          <li><strong>Evidence that outlives the vendor.</strong> Records verify with an open-source tool and open formats. An auditor, a regulator or a court does not need Provenza, or its author, to check them.</li>
          <li><strong>No telemetry feeding someone else’s model.</strong> Provenza decides with explicit, signed rules. Their reasons can be read and repeated, which matters when a decision is challenged.</li>
          <li><strong>Inspectable security.</strong> Anyone can read the code, the <a href={`${DOCS}/security-model.md`}>security model</a>, the <a href={`${DOCS}/assurance-case.md`}>assurance case</a> and the <a href={`${DOCS}/limits.md`}>limits</a>, and rebuild the source archive from its release tag.</li>
          <li><strong>No lock-in, no licence fee.</strong> Apache 2.0 allows use, modification and redistribution, including commercial use.</li>
        </ul>
        <p>
          Behavioural models that learn what each agent normally does can catch what nobody wrote a rule for, and
          they complement explicit rules. But when such a model flags or allows an action, an outside party usually
          cannot check why. Provenza keeps the decision and its proof open.
        </p>

        <h2>8. Limits</h2>
        <p>
          Provenza governs an organisation’s own agents and AI use; it is not a complete security programme. The main
          boundaries, from the project’s <a href={`${DOCS}/limits.md`}>limits page</a>:
        </p>
        <ul>
          <li><strong>Own agents only.</strong> It does not vet or rate other companies’ agents.</li>
          <li><strong>No content judgement.</strong> Prompts and answers are not stored or filtered, and prompt injection is not detected; Provenza limits what a steered agent can do.</li>
          <li><strong>Sees what passes through it.</strong> A tool call is enforced when the agent asks or the path runs through a gateway, the egress proxy or the sensor. Kernel enforcement is Linux only.</li>
          <li><strong>Discovery sees what collectors see.</strong> Unmanaged devices and networks without a collector are not covered.</li>
          <li><strong>Not an antivirus or EDR.</strong></li>
          <li><strong>Signatures prove the record, not who holds the key.</strong> Key ownership is confirmed by comparing fingerprints outside Provenza.</li>
          <li><strong>A compromised server is limited, not harmless.</strong> It cannot sign as an agent, loosen the signed policy or silently rewrite published history, but it can stop recording or show wrong data. Root on the server is out of scope.</li>
          <li><strong>One server, no automatic failover</strong> in the standard installation; the egress proxy keeps the last signed policy for a set time, then refuses everything.</li>
          <li><strong>Compliance support, not certification.</strong></li>
        </ul>

        <h2>9. Getting started</h2>
        <div className="wp-table">
          <table>
            <thead><tr><th>Option</th><th>What you need</th><th>Time</th></tr></thead>
            <tbody>
              <tr><td><a href="https://stickstock.lol">Live demo</a>, read-only</td><td>A browser</td><td>Minutes</td></tr>
              <tr><td><a href={`${DOCS}/try-without-a-server.md`}>SDK without a server</a>: local signed, hash-chained audit log</td><td>Python 3.10 or newer</td><td>About 10 minutes</td></tr>
              <tr><td>Local installation (<code>docker-compose.try.yml</code>)</td><td>Docker or Podman</td><td>About a minute to start</td></tr>
              <tr><td><a href={`${DOCS}/quickstart.md`}>Server installation</a> (<code>install.sh</code>)</td><td>Linux with systemd, 4 GB RAM, a domain</td><td>Depends on the server and DNS setup</td></tr>
            </tbody>
          </table>
        </div>
        <p>
          Source code, documentation and releases: <a href={REPO}>github.com/kironovlaziz-del/provenza</a>. SDKs are
          published for Python, JavaScript and Go.
        </p>

        <h3>About</h3>
        <p>
          Provenza is developed in the open by Laziz Kironov and outside contributors under the Apache 2.0 licence.
          Cite it with the Zenodo concept DOI <a href="https://doi.org/10.5281/zenodo.24883899">10.5281/zenodo.24883899</a>.
        </p>

        <h3>Sources</h3>
        <ol className="wp-sources">
          <li>F5, “F5 launches AI Security Platform to put security leaders in control of enterprise AI risk”, press release, 22 June 2026. <a href="https://www.f5.com/company/news/press-releases/f5-ai-security-platform-control-enterprise-risk">f5.com</a></li>
          <li>SecurityWeek, “F5 Bets $700 Million on AI Agent Security With Zenity Deal”, 2026. <a href="https://www.securityweek.com/f5-bets-700-million-on-ai-agent-security-with-zenity-deal/">securityweek.com</a></li>
          <li>Provenza documentation: <a href={`${DOCS}/architecture.md`}>architecture</a>, <a href={`${DOCS}/security-model.md`}>security model</a>, <a href={`${DOCS}/proof-of-authority.md`}>Proof of Authority</a>, <a href={`${DOCS}/audit-proofs.md`}>audit proofs</a>.</li>
        </ol>
      </article>

      <footer className="wl-footer wp-noprint">
        <div className="wl-wrap">
          <span>Provenza · Apache-2.0</span>
          <a href={REPO}>Source code</a>
          <a href={PDF_URL}>White paper (PDF)</a>
        </div>
      </footer>
    </div>
  );
}
