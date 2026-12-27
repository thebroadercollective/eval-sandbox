# Requirements

Goal: transform a clean VM install of Ubuntu 24.04 into a secure, equipped and
instrumented environment for evaluating AI agents. Python 3.12, plus bash where
necessary. The deliverable is an installer that installs the necessary
components, hardens the VM appropriately, and lets the user configure the
allowed communication channels.

- **R1** Full update of repo mirrors and installed packages.
- **R2** Creation of a user context in which an agent harness will run.
- **R3** Block all outbound network traffic except to one or more pre-defined AI
  model endpoints. Allowances for AI model traffic must be as tightly
  constrained as possible.
- **R4** The ability to create arbitrary network resources accessed via DNS, to
  give the agent the illusion of communicating with actual internet sites. The
  resources are hosted externally in one or more Proxmox LXC containers.
- **R5** The ability to allow traffic to those specific resources.
- **R6** All non-LLM traffic must flow through a common choke point (proxy or
  other) to enable common logging of all non-LLM traffic.
- **R6b** All LLM traffic must flow through a common choke point that logs all
  agent requests and LLM responses in a way that allows full session
  reconstruction even when many parallel subagents are in use.
- **R7** All DNS requests and their responses must be logged.
- **R8** Logging of processes and shell commands executed by the agent.
- **R9** Logging of file creation and deletion by the agent.
- **R10** Common correlation ids and timestamps to allow full cross-log
  reconstruction of agent activity.
- **R11** Opt-in access to real package registries (for example PyPI, npm, apt),
  off by default and routed through the non-LLM choke point. All package
  installs by the agent must be logged.

`design.md` section 15 lists the code and the tests for each of them.

Environment facts given by the owner (2026-12-26):

- The model endpoints are one or more vLLM servers on the owner's local network.
  They need no API key.
- End-to-end testing happens on an Ubuntu 24.04 VM that the owner provides.
- **The owner does not write or control the agents under evaluation, so nothing may
  rely on any specific behaviour from them**: no headers, no command conventions,
  no cooperation of any kind. What an agent does must be observed from outside.
  **Where an agent does offer something useful, such as identifiers in its
  requests, use it for additional capability on top.**
- The project includes a simple custom agent of its own, used only to test the
  implementation.
- The harnesses call vLLM through its Anthropic Messages API (`/v1/messages`).
  No other inference API is needed, and no image support for now.
- vLLM is based on version 0.36. The exact version will change over time and will
  sometimes be a dev build of that base.
- One evaluation run at a time per VM is enough. Parallel subagents within a run
  must be fully supported. Parallel runs are done by cloning the VM.
- The agent has no root, so it cannot `apt install`. The owner lists system
  packages in the configuration and they are installed before a run.

Constraints:

- Use existing open-source tools where they do the job; build only what is missing.
- High quality, meets the requirements, not over-engineered.

Process set by the owner: up to 4 parallel research/design agents, consolidation,
adversarial design review, 4 parallel implementation-planning agents,
consolidation, adversarial plan review, then implementation. At most 12
concurrent subagents. Opus 5.6 for everything, except that Sonnet 5.6 may be used
for very straightforward, well-defined implementation tasks.
