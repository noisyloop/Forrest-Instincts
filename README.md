# Forrest-Instintcs — Forensics Research

**A field map of forensics: what it is, every major branch, and where AI fits — both as a tool for investigators and as a thing that now has to be investigated itself.**

> **Status:** Reading material. This is a research/reference document, not a site and not a manifesto. It's meant to be read top-to-bottom or dipped into by section, and to point you at primary sources when you want to go deeper.
>
> **Method note:** Everything here is drawn from standards bodies, peer-reviewed papers, vendor and lab documentation, and reputable reporting. Sources are named inline and collected in [References](#references). Where a field is genuinely contested or immature (AI forensics especially), that's called out rather than smoothed over. Nothing here is legal advice; admissibility rules vary by jurisdiction.
>
> **Scope note:** Forensics is a huge tent. This document surveys the *whole* tent briefly, then spends most of its time in digital and AI forensics, because that's where the repo lives.

---

## Table of Contents

1. [Foundations: what "forensic" actually means](#1-foundations-what-forensic-actually-means)
2. [The traditional forensic science disciplines (a quick survey)](#2-the-traditional-forensic-science-disciplines-a-quick-survey)
3. [Digital forensics: the branches](#3-digital-forensics-the-branches)
   - 3.1 [Computer / disk forensics](#31-computer--disk-forensics)
   - 3.2 [File system forensics](#32-file-system-forensics)
   - 3.3 [Memory forensics](#33-memory-forensics)
   - 3.4 [Network forensics](#34-network-forensics)
   - 3.5 [Mobile device forensics](#35-mobile-device-forensics)
   - 3.6 [Cloud forensics](#36-cloud-forensics)
   - 3.7 [Database forensics](#37-database-forensics)
   - 3.8 [Malware forensics & reverse engineering](#38-malware-forensics--reverse-engineering)
   - 3.9 [Email & browser forensics](#39-email--browser-forensics)
   - 3.10 [Multimedia forensics (image / video / audio)](#310-multimedia-forensics-image--video--audio)
   - 3.11 [IoT & smart-environment forensics](#311-iot--smart-environment-forensics)
   - 3.12 [Vehicle forensics](#312-vehicle-forensics)
   - 3.13 [Financial / crypto / fintech forensics](#313-financial--crypto--fintech-forensics)
4. [AI forensics: the frontier](#4-ai-forensics-the-frontier)
   - 4.1 [Lens A — AI *for* forensics](#41-lens-a--ai-for-forensics-ml-assisted-investigation)
   - 4.2 [Lens B — forensics *of* AI models](#42-lens-b--forensics-of-ai-models-model-forensics)
   - 4.3 [Lens C — synthetic media / deepfake forensics](#43-lens-c--synthetic-media--deepfake-forensics)
   - 4.4 [Lens D — AI-agent / LLM incident forensics](#44-lens-d--ai-agent--llm-incident-forensics)
5. [Anti-forensics](#5-anti-forensics)
6. [Standards, frameworks & admissibility](#6-standards-frameworks--admissibility)
7. [The toolbox](#7-the-toolbox)
8. [Curated reading list](#8-curated-reading-list)
9. [References](#references)

---

## 1. Foundations: what "forensic" actually means

The word comes from the Latin *forum* — the public square where disputes were argued out loud. "Forensic" therefore means *for use in a legal or evidentiary setting*. That single idea is the whole discipline in miniature: forensics isn't just "figuring out what happened," it's figuring out what happened **in a way that will survive scrutiny by someone who wants to tear your conclusion apart.** Everything else — the tools, the standards, the paranoia about handling — flows from that.

A few load-bearing principles show up across *every* branch, physical or digital:

**Locard's Exchange Principle.** Edmond Locard's idea that "every contact leaves a trace" — the perpetrator both brings something to a scene and takes something away. In physical forensics that's fibers and fingerprints. In digital forensics it generalizes into artifacts: log entries, timestamps, cache files, registry keys, memory residue. Whether it *fully* applies to purely digital contact is a debate the Open University's forensics course actually poses to students, and it's a good one to sit with [OpenLearn, ref. 6].

**Chain of custody.** A documented, unbroken record of who handled a piece of evidence, when, why, and what they did to it. A break in the chain doesn't necessarily mean the evidence is fake — it means you can no longer *prove* it isn't, which in a legal setting is usually fatal. NIST SP 800-86 and ISO/IEC 27037 both center this [refs. 38, 39].

**Forensic soundness.** The principle that acquiring and examining evidence should not alter it — and where alteration is unavoidable (as it often is with live systems), the changes must be understood, minimized, and documented. This is why disk imaging uses **write blockers**, why acquisitions are verified with **cryptographic hashing** (typically SHA-256; MD5 still appears in legacy tooling), and why "image first, analyze the copy" is gospel.

**Order of volatility.** Evidence has a shelf life. RAM contents, running processes, network connections, and cache vanish on power-off; disk data persists. NIST SP 800-86 formalizes a collection priority: grab the volatile, ephemeral stuff first, the durable stuff later [refs. 39, 44]. This single ordering is why memory forensics and "live acquisition" exist as their own subfields.

**Live vs. dead acquisition.** *Dead* (or "static") forensics pulls the plug and images the disk of a powered-off machine — clean, reproducible, but loses everything volatile. *Live* forensics captures a running system — richer, but every action you take changes the machine you're examining, so it demands discipline and documentation. Modern practice, especially with full-disk encryption and cloud dependencies, leans increasingly live.

### The investigative process

Most frameworks describe the same arc with slightly different vocabulary. NIST SP 800-86 ("Guide to Integrating Forensic Techniques into Incident Response") uses a clean four-phase model — **Collection → Examination → Analysis → Reporting** — and is aimed at IT/security teams rather than crime labs [refs. 39, 44]. ISO/IEC 27037 breaks the front end into **identification, collection, acquisition, and preservation** [refs. 38, 39]. Either way the spine is: find it, grab it without breaking it, make sense of it, and write it up so someone else can follow your reasoning.

### Admissibility: the legal gate

None of the above matters if a court throws your evidence out. Two U.S. standards dominate that gate:

- **Frye standard** (*Frye v. United States*, 1923): scientific evidence is admissible if the technique has "general acceptance" in its field. Originated in the rejection of an early lie-detector test [ref. 51].
- **Daubert standard** (*Daubert v. Merrell Dow*, 1993): the more modern federal test, making the judge a "gatekeeper" who weighs testability, peer review, known error rates, and general acceptance. The American Academy of Forensic Sciences' Jurisprudence section exists partly to grapple with how Daubert applies to new techniques [refs. 46, 48].

Daubert is why "known error rate" is a phrase that should make you nervous about deploying a black-box ML classifier as courtroom evidence — a tension we'll hit hard in [Part 4](#4-ai-forensics-the-frontier).

---

## 2. The traditional forensic science disciplines (a quick survey)

Digital forensics grew up *outside* mainstream forensic science and was only later "fully absorbed and recognised as a branch," as the Open University puts it [ref. 6]. It's worth knowing the wider family, both for context and because AI is now touching all of it. The **American Academy of Forensic Sciences (AAFS)** organizes the field into roughly 11 sections, which is the closest thing to an official taxonomy [refs. 45, 48, 49]:

- **Criminalistics** — the "trace evidence" core: fibers, glass, paint, soil, gunshot residue, impression evidence.
- **Digital & Multimedia Sciences** — computer/digital forensics and multimedia analysis (this repo's home; AAFS folded it in as its own section).
- **Forensic Pathology / Biology** — cause and manner of death via autopsy; DNA and serological analysis. AAFS combines these two [ref. 49].
- **Toxicology** — drugs, poisons, alcohol, and their metabolites in biological samples.
- **Physical Anthropology** — identification of human skeletal remains (age, sex, ancestry, trauma).
- **Odontology** — dental identification and bite-mark analysis (the latter increasingly scientifically contested).
- **Questioned Documents** — handwriting, ink, paper, forgery, and alteration analysis.
- **Engineering & Applied Sciences** — failure analysis, accident reconstruction, fire/arson.
- **Psychiatry & Behavioral Science** — competency, criminal behavior, profiling.
- **Jurisprudence** — the law/admissibility side (Daubert lives here).
- **General** — everything else: forensic accounting, nursing, art, veterinary science, photography [ref. 46].

Adjacent specialties worth knowing because they show up constantly: **forensic entomology** (insect life-cycles to estimate time of death), **ballistics/firearms**, **fingerprint/latent print analysis**, **bloodstain pattern analysis**, and **microbial forensics**. Many of these are sub-branches of forensic biology [ref. 50].

The reason to keep this map in view: forensic science is fundamentally about *inference under adversarial scrutiny*, and every discipline above is currently being nudged (for better and worse) by machine learning — DNA mixture deconvolution, handwriting comparison, ballistics matching, and image enhancement are all active AI target areas [ref. 15]. That convergence is exactly what makes [Part 4](#4-ai-forensics-the-frontier) the interesting part.

---

## 3. Digital forensics: the branches

Digital forensics is "a branch of forensic science that focuses on identifying, acquiring, processing, analysing, and reporting on data stored electronically" [ref. 10]. It has fractured into subdomains because the *nature of the evidence* differs so wildly across environments — volatility, data format, technical access, and legal reach all change [ref. 10]. The boundaries genuinely overlap (a phone's SD card is arguably mobile *and* computer forensics [ref. 6]), so treat this as a working taxonomy, not a rulebook. IBM, ScienceDirect, and multiple surveys converge on roughly the following set [refs. 4, 9, 10].

### 3.1 Computer / disk forensics

The original branch, sometimes just called **cyber forensics**: recovery and analysis of data on computers, laptops, servers, and storage media [refs. 3, 4]. Core techniques include **disk imaging** (bit-for-bit copies), **data carving** (recovering files or fragments from headers/footers when the file system is gone), recovering deleted files from unallocated space and slack space, and **timeline analysis** to reconstruct the sequence of events [ref. 9]. This is where the write-blocker/hash/image discipline was invented and where most of the tooling ecosystem started.

### 3.2 File system forensics

Sometimes treated as part of computer forensics, sometimes broken out [ref. 4]: the detailed study of *how a specific file system records reality* — NTFS, ext4, APFS, FAT, HFS+. Each stores metadata differently (creation/modification/access times, journaling, MFT records, inodes), and those differences are exactly what let you catch tampering. A classic example: NTFS keeps some timestamps in the `$STANDARD_INFORMATION` attribute (easy to fake) and others in `$FILE_NAME` (harder), so cross-referencing them exposes timestomping [ref. 61]. This is where deep knowledge pays off.

### 3.3 Memory forensics

Analysis of volatile data in RAM — "also called live acquisition" [ref. 6]. Memory holds things that may never touch disk: running and hidden processes, injected code, decryption keys, network connections, clipboard contents, and fileless/in-memory-only malware [refs. 1, 4]. Because RAM evaporates on power-off, memory forensics sits at the top of the order-of-volatility priority. The dominant open-source tool is the **Volatility Framework** (now Volatility 3); Rekall and WindowsSCOPE are others [ref. 7]. Memory forensics is disproportionately important in modern intrusion investigations precisely because sophisticated attackers try to stay off disk.

### 3.4 Network forensics

Monitoring, capturing, and analyzing network traffic to identify intrusions, reconstruct sessions, and gather evidence [refs. 1, 2]. The defining constraint: **network data is extremely volatile — once transmitted, it's gone** unless something was capturing it [ref. 2]. That's why network forensics is often described as *proactive*: you need packet capture, NetFlow, or logging already running before the incident. Techniques include packet analysis (Wireshark, tcpdump), protocol reconstruction, and flow analysis. In smart environments it's also how you track data moving between devices [ref. 8].

### 3.5 Mobile device forensics

Recovery of evidence from phones, tablets, PDAs, smartwatches, GPS units — "any device with internal memory and communication capabilities" [refs. 2, 4]. It's arguably the highest-stakes consumer branch today because phones are the richest single source of evidence about a person: location history, messages, app data, photos with EXIF, health data. It's also the hardest, because of full-disk encryption, secure enclaves, locked bootloaders, and constant OS churn. Acquisition tiers run from logical (what the OS will hand over) to file-system to full physical extraction. NIST SP 800-101 is the reference guideline; commercial extraction (Cellebrite, GrayKey, Magnet) dominates because the technical bar is so high.

### 3.6 Cloud forensics

Officially a **sub-branch of network forensics**, concerned with data in cloud storage, SaaS, and virtualized/serverless environments [refs. 1, 3, 5]. It's exploding — one survey pegs cloud-forensics market growth at ~16.5% CAGR through 2031 [ref. 5]. It's also uniquely hard, and the reasons are structural, not technical: **you don't own the hardware**, evidence is spread across data centers and jurisdictions, multi-tenancy mixes your data with strangers', logs may be retained briefly or not at all, and you're dependent on the provider's cooperation and API surface. "Evidence is no longer confined to a single host but is dispersed across multiple [locations]" is the recurring complaint [ref. 2]. Chain of custody gets philosophically fuzzy when the "custodian" is AWS.

### 3.7 Database forensics

Recovery and analysis of databases, their metadata, in-memory data, and the log of actions taken against them [refs. 1, 4]. Used heavily to prove or disprove fraudulent transactions and to validate transaction timing via timestamps [ref. 3]. Techniques dig into transaction logs, redo/undo logs, and cached pages to reconstruct what changed, when, and by whom — even after rows were "deleted."

### 3.8 Malware forensics & reverse engineering

Analysis of malicious code to determine what it does, how it spreads, what it touched, and ideally who wrote it. Overlaps memory forensics (much modern malware is memory-resident) and network forensics (C2 traffic). Core methods: **static analysis** (disassembly, decompilation without running it), **dynamic analysis** (detonation in a sandbox/VM), and behavioral/network analysis [ref. 9]. Rule-based hunting with **YARA** and sandbox detonation are the daily-driver techniques. This is the branch that most directly feeds threat intelligence and attribution.

### 3.9 Email & browser forensics

Often folded into computer forensics but distinct enough to name. **Email forensics** analyzes headers, routing, timestamps, and attachments to trace origin and detect spoofing/phishing/BEC. **Browser forensics** reconstructs a user's activity from history, cache, cookies, downloads, autofill, and local storage — frequently the richest behavioral timeline on a machine.

### 3.10 Multimedia forensics (image / video / audio)

AAFS pairs "digital & multimedia" for a reason. This branch establishes the **authenticity, integrity, and provenance** of images, video, and audio: detecting forgery, splicing, and manipulation; analyzing compression artifacts and sensor noise (PRNU — photo-response non-uniformity, a camera's "fingerprint"); recovering EXIF/metadata; and enhancing low-quality footage [refs. 3, 15]. It's the historical foundation that **deepfake forensics** ([4.3](#43-lens-c--synthetic-media--deepfake-forensics)) is now built on top of.

### 3.11 IoT & smart-environment forensics

A fast-growing subdomain driven by the sheer sprawl of connected devices [ref. 5]. IoT forensics is brutal because devices are heterogeneous, resource-constrained, often store little locally, use proprietary protocols, and push data to the cloud — so evidence is fragmented across the device, the network, and the vendor cloud simultaneously [ref. 8]. Smart speakers, doorbells, wearables, and home hubs have all become evidence sources in real cases. Surveys increasingly treat "digital forensics in smart environments" as its own research track [ref. 8].

### 3.12 Vehicle forensics

Modern cars are computers on wheels: infotainment systems, telematics, event data recorders ("black boxes"), and paired-phone data. Vehicle forensics recovers location history, call/contact syncs, speed and braking data, and system events. It sits at the intersection of mobile, IoT, and embedded forensics and is growing with connected-car adoption.

### 3.13 Financial / crypto / fintech forensics

ScienceDirect explicitly lists **fintech forensics** as a modern subdomain [ref. 9], and **forensic data analysis** — analyzing structured and unstructured data for financial crime — is a recognized branch [ref. 3]. In practice this now includes **blockchain/cryptocurrency forensics**: tracing transactions across public ledgers, clustering wallet addresses, and de-anonymizing flows through exchanges. It overlaps heavily with forensic accounting (an AAFS "General" specialty) and increasingly leans on graph analysis and ML.

---

## 4. AI forensics: the frontier

This is the part worth slowing down for, because **"AI forensics" is an overloaded term that means at least four different things**, and most articles quietly pick one and pretend it's the whole field. It's worth separating them cleanly, because they have almost nothing in common except the acronym.

Andrew Marshall, Amanda Minnich, and colleagues' 2019 paper *"Founding the Domain of AI Forensics"* is the clearest early attempt to actually stake out the ground [ref. 30]. The framing below extends that into the four lenses that matter now.

> **Why this matters, plainly:** as AI systems become decision-makers and even the *execution layer* of business operations, two problems arrive at once — investigators get powerful new tools (Lens A), and AI systems themselves become the thing that failed, lied, or was attacked and must be investigated (Lenses B, C, D). One security researcher put the operational shift bluntly: when AI systems fail, "key forensic evidence can disappear inside model reasoning and orchestration logic before any conventional endpoint signal is produced" [ref. 68].

### 4.1 Lens A — AI *for* forensics (ML-assisted investigation)

The most mature and least conceptually novel lens: **using machine learning to do forensic work faster.** The driver is data volume — investigators drown in terabytes, and ML can triage, classify, and surface patterns humans would miss [refs. 13, 17, 19].

Concrete applications appearing across the literature:
- **Evidence triage and prioritization** — ranking which devices or data to examine first [ref. 11].
- **Anomaly and pattern detection** in logs and network data to flag cybercrime activity [ref. 13].
- **NLP over seized text** — emails, chats, social media — to find relevant content and relationships [ref. 13].
- **Deep learning for multimedia evidence** — face recognition, object detection, image/audio enhancement [refs. 13, 15].
- **Steganalysis and anti-forensics detection** — spotting hidden data or timestomping at scale [ref. 55].
- **Predictive assistance** — ranking evidence usefulness based on past case outcomes [ref. 11].

**The honest caveats — and they're big.** At the 2025 "Harnessing AI for Forensic Science" symposium (RTI International, NIST, Johns Hopkins), experts stressed that these tools carry "high risks — such as important evidence being misclassified as not worth testing," with potential "life-or-death consequences for defendants," and that any system needs *proven reliability and robustness* before deployment [ref. 11]. The **black-box problem** collides directly with the Daubert standard: if you can't state a known error rate or explain a decision, it's shaky in court [ref. 15]. And surveys note a large gap between recognition of AI's value and actual adoption in real casework [ref. 16]. Explainable AI, not raw accuracy, is the bottleneck here.

### 4.2 Lens B — forensics *of* AI models (model forensics)

This is the genuinely new science, and the one closest to security research. **Model forensics** treats the model itself as the subject of investigation — reaching "conclusions that are reproducible, auditable and attributable after anomalies, disputes or security incidents occur" [ref. 29]. It borrows the *ballistics* metaphor directly: just as trace patterns on a bullet infer the weapon, model traces infer the model's type, origin, and creator [refs. 29, 30].

The *Founding the Domain of AI Forensics* taxonomy breaks it into evidence types [ref. 30]:

- **Model authentication forensics** — verifying a model is what it claims to be, and hasn't been tampered with or swapped in the ML supply chain. Watermarking is one route, but watermarks can be forged or stripped, so software-level hashing is often more reliable [ref. 30].
- **Model identification / extraction forensics** — when the model is a black box (unknown parameters/architecture), techniques like model inversion and extraction can replicate its behavior for testing. Because replicas are approximate, quantifying uncertainty is essential for legal soundness [ref. 30].
- **Model ballistics / fingerprinting** — identifying model lineage and source attribution from behavioral signatures, structural fingerprints, or implementation artifacts [refs. 29, 30]. GAN-generated images, for instance, carry model-specific fingerprints [ref. 36].
- **Backdoor / poisoning forensics** — detecting whether a model was backdoored, corrupted via data poisoning, or is intentionally malicious [ref. 30]. This is the supply-chain-security angle: a compromised model in your pipeline is a forensic target.

Closely related active research areas:
- **Model provenance / "Model DNA"** — determining whether a source model is the ancestor of a target model, by encoding training-data and input/output behavior into a compact fingerprint [ref. 34].
- **Model attribution challenges** — MITRE, Hugging Face, and others ran a *Machine Learning Model Attribution Challenge* where participants identified which public base models underlay a set of anonymous fine-tuned LLMs, using only their text output [ref. 31]. Notably, the *manual* heuristic approaches beat the automated statistical ones — a sign of how young this is.
- **Training-data attribution (TDA)** — tracing a model's outputs back to influential training examples via influence functions, Data Shapley, or gradient-tracking methods. These scale poorly to modern LLMs and become "fundamentally unstable" across multi-stage training [ref. 35]. Anthropic's own influence-functions work (Grosse et al.) is part of this lineage.
- **Domain forensics for black-box models** — inferring what data domain (even fine-grained attributes) an unknown model was trained on [ref. 33].

This lens is where a security-research mindset transfers almost directly: it's supply-chain analysis, fingerprinting, and attribution, just aimed at weights instead of binaries.

### 4.3 Lens C — synthetic media / deepfake forensics

The most publicly visible lens, and effectively **multimedia forensics ([3.10](#310-multimedia-forensics-image--video--audio)) recast for the generative era.** A 2025 MDPI survey (the FF4ALL project) frames the scope as four areas: **detection, attribution & recognition, passive & active authentication,** and methods that survive real-world conditions [refs. 23, 24].

**Detection** — the arms race. Techniques span:
- Pixel-level inconsistencies via CNNs — unnatural lighting, shadows, edge artifacts around swapped faces, wrong eye reflections [ref. 20].
- Biological-signal analysis — unnatural blinking, imperfect lip-sync, physiologically impossible head/body motion; some methods look for a photoplethysmography ("heartbeat") signal that real video has and fakes often don't [ref. 20].
- Frequency-domain and spatial artifacts left by GANs and diffusion models [ref. 25].
- **AI generator fingerprinting** — every generator leaves a characteristic algorithmic signature that forensic tools can learn to attribute [ref. 20]. (This is Lens B bleeding into Lens C.)

**Authentication** splits into two philosophies. *Passive* authentication analyzes the media after the fact for tell-tale artifacts. *Active* authentication builds provenance in at creation time — the **C2PA / Content Credentials** standard (cryptographically signed capture-and-edit history) is the leading example [ref. 23].

**The hard, honest problems:**
- **Generalization collapse.** Detectors that score near-perfect on academic datasets fall apart on real content. The *Deepfake-Eval-2024* benchmark — in-the-wild fakes from social media in 52 languages — dropped state-of-the-art open-source detector AUC by ~50% (video), ~48% (audio), and ~45% (image) versus their original benchmarks [ref. 26]. Academic benchmarks are, bluntly, out of date [ref. 26].
- **Anti-forensic deepfakes.** Adversaries add imperceptible perturbations specifically to defeat detectors, causing classifiers to label fakes as authentic. Newer work adds a *three-class* strategy (real / forged / anti-forensic) to fight back [ref. 25].
- **Model churn.** The 2025 ACM Multimedia deepfake-forensics workshop (DFF-2025) explicitly acknowledges that "approaches effective today may quickly lose relevance" as generators evolve [ref. 22].

This is a domain where declaring victory is a mistake; it's structurally a treadmill.

### 4.4 Lens D — AI-agent / LLM incident forensics

The newest lens, and the one most likely to matter for anyone building or securing agentic systems. When an autonomous AI agent causes an incident, **traditional software forensics doesn't fit** — the evidence types are different and often ephemeral [refs. 64, 71].

The distinctive evidence types an AI-agent incident needs [refs. 64, 71]:
- **LLM session reconstruction** — the *exact* system prompt at execution time, the complete conversation history fed to the model, the model version and inference parameters, and the raw output *before* any post-processing [ref. 64].
- **Tool-call attribution chains** — which tool the agent invoked, with what arguments, authorized by which policy [refs. 64, 66].
- **Memory-state archaeology** — reconstructing an agent's memory/RAG state at the time of the incident [ref. 64].
- **Prompt-injection forensics** — determining whether injected content in the input stream diverted the agent, and tracing where it entered [refs. 64, 71].
- **Causal attribution in multi-agent incidents** — building a "responsibility graph": which agent influenced which, and where the failure originated [refs. 64, 66].

**Why it's uniquely hard:** the decisive evidence lives inside model reasoning and orchestration logic and can vanish before any conventional endpoint signal exists [ref. 68]. The consensus fix is **forensic readiness by design**: evidence preservation must begin *before* incidents, because post-hoc collection is almost always too late [ref. 64]. That means immutable, cryptographically-linked (e.g., hash-chained) audit logs capturing prompt → reasoning → action → result for every step [refs. 64, 66], with long-term retention for compliance.

**Attack vectors this lens investigates:**
- **Prompt injection** — ranked the #1 vulnerability in the **OWASP Top 10 for LLM Applications** [ref. 65]. Includes *indirect* injection, where the payload rides in through a data plane — e.g., **LogJack**, where a malicious string in a CloudWatch log entry reaches an LLM debugging agent and triggers command execution [ref. 69].
- **Tool misuse and data exfiltration** — e.g., the Trail of Bits audit of an AI browser showing four prompt-injection techniques exfiltrating email data [ref. 68].

**Frameworks and governance to align with:** **MITRE ATLAS** (adversarial-tactics taxonomy for ML systems — the ATT&CK analog for AI) [ref. 65]; the **OWASP LLM Top 10** [ref. 65]; the **NIST AI Risk Management Framework**; and **ISO/IEC 42001** for AI management systems [ref. 65]. There's even research using LLMs *to do* provenance forensics (ProvSEEK), which — recursively — has to defend its own agents against prompt injection [ref. 67].

> **Note on the two directions in one place:** Lens A uses AI to investigate the world. Lenses B/C/D investigate AI itself. If you studied AI forensics from the security side, you were almost certainly in B and D — model fingerprinting, poisoning/backdoors, prompt-injection forensics, and audit-log design are the security-research heartland of this field.

---

## 5. Anti-forensics

You can't understand forensics without understanding the people trying to defeat it. **Anti-forensics** is "the dark twin of digital forensics" [ref. 58]: any technique that hinders analysis, destroys evidence, or misleads investigators. **Dr. Marcus Rogers'** widely-cited taxonomy sorts it into five categories [ref. 54]:

1. **Data hiding** — concealing data so it's hard to find. Includes **encryption** (VeraCrypt), **steganography** (hiding data in the least-significant bits of images/audio/video so its very *existence* is hidden — unlike encryption, which only hides content) [ref. 56], NTFS **Alternate Data Streams**, and stashing data in slack space or hidden partitions [refs. 58, 59].
2. **Artifact wiping** — destroying data. Secure-delete tools (`sdelete`, `shred`, Eraser, BleachBit), full-disk wipers (DBAN), and at the extreme, **degaussing** or **physical destruction** (NIST notes disintegration, incineration, pulverizing, shredding, melting) [refs. 55, 57].
3. **Trail obfuscation** — corrupting or falsifying evidence to send investigators the wrong way. **Timestomping** (altering file timestamps — Metasploit's `Timestomp` is the classic tool) is the poster child, along with log manipulation, spoofing, and metadata forgery (e.g., faking EXIF GPS) [refs. 57, 58, 60].
4. **Attacks against forensic tools** — exploiting the analysis software itself, e.g., hash collisions or malformed data that crashes or misleads the tool [ref. 59].
5. **Physical** — the meatspace category: destroying or hiding the hardware.

**Detection cuts back.** The recurring theme in countermeasures: attackers alter the *easy* timestamps but miss the deep ones, so **cross-referencing multiple sources** — file-system timestamps against system logs, backups, and `$FILE_NAME` vs `$STANDARD_INFORMATION` — exposes manipulation [refs. 55, 61]. Memory forensics defeats disk-wiping of live malware; entropy analysis flags steganography; and — closing the loop with Lens A — ML is increasingly used to spot the statistical fingerprints of obfuscation at scale [refs. 55, 58]. Real APT groups (the ASEC writeup on **Lazarus** is a good case study) systematically chain data hiding, artifact wiping, and trail obfuscation [ref. 54].

---

## 6. Standards, frameworks & admissibility

The stuff that turns "I found something" into "I found something that holds up."

**Process & evidence-handling standards:**
- **NIST SP 800-86** — *Guide to Integrating Forensic Techniques into Incident Response.* Four-phase model (Collection → Examination → Analysis → Reporting), aimed at IT/security teams, dominant in academic/US contexts [refs. 38, 39, 44].
- **NIST SP 800-101** — mobile device forensics guidelines.
- **ISO/IEC 27037** — identification, collection, acquisition, and preservation of digital evidence; the most globally recognized reference, industry-favored [refs. 38, 39].
- **ISO/IEC 27041** — assurance/suitability of investigation methods.
- **ISO/IEC 27042** — analysis and interpretation of evidence (complements 27037's collection focus) [ref. 39].
- **ISO/IEC 27043** — incident investigation principles and processes.
- **ISO/IEC 27050** — electronic discovery (eDiscovery).
- **ISO/IEC 17025** — general lab competence; the accreditation backbone for tool validation, repeatability, and reproducibility [ref. 9].

**Guidelines & bodies:**
- **SWGDE** (Scientific Working Group on Digital Evidence) — U.S. best-practice guidelines, e.g. for forensic acquisition with full metadata [ref. 39].
- **ACPO Good Practice Guide for Digital Evidence** — the influential UK principles (notably: don't change data on the original; if you must access original data, be competent and document it).
- **AAFS** — professional home of the discipline sections and Daubert-implementation debates [refs. 46, 48].

**Admissibility (U.S.):** **Frye** (general acceptance, 1923) and **Daubert** (judge as gatekeeper: testability, peer review, error rate, acceptance, 1993) [refs. 46, 51]. The interaction between "known error rate" and black-box ML is the open problem of [Part 4](#4-ai-forensics-the-frontier).

**AI-specific frameworks:** **MITRE ATLAS**, **OWASP Top 10 for LLM Applications**, **NIST AI RMF**, and **ISO/IEC 42001** — see [4.4](#44-lens-d--ai-agent--llm-incident-forensics) [ref. 65].

**Complementary security standards:** **NIST SP 800-53** (broader security controls) and **ISO/IEC 27035** (incident management) both dovetail with SP 800-86 [ref. 44].

---

## 7. The toolbox

A practitioner-oriented map, not an exhaustive list. Open-source unless noted.

**All-in-one / disk & file system**
- **The Sleuth Kit + Autopsy** — the open-source workhorse for disk and file-system analysis, file carving, and timeline building [ref. 58].
- **X-Ways Forensics** *(commercial)* — lightweight, powerful disk forensics [ref. 58].
- **FTK / FTK Imager** *(commercial; Imager is free)* — imaging and analysis [refs. 7, 58].
- **EnCase** *(commercial)* — long-standing court-tested platform [refs. 7, 58].
- **CAINE** — a Linux distro purpose-built for forensics [ref. 7]. (**SIFT Workstation** and **Kali** are the other common analysis environments.)

**Memory**
- **Volatility 3** — the standard for RAM analysis [refs. 58, 60]. **Rekall**, **WindowsSCOPE** [ref. 7].

**Network**
- **Wireshark** / **tcpdump** — packet capture and analysis [ref. 7]. **NetworkMiner**, **Zeek**, **Arkime** for flow/session reconstruction.

**Mobile** *(mostly commercial — the access bar is high)*
- **Cellebrite UFED**, **Magnet AXIOM**, **GrayKey**, **Oxygen Forensic Detective**.

**Timeline & triage**
- **Plaso / log2timeline** — super-timeline generation. **RegRipper** (Windows registry), **bulk_extractor** (fast artifact scraping).

**Malware / hunting**
- **YARA** — pattern-based malware identification. **Cuckoo/CAPE** sandboxes, **Ghidra** / **radare2** for reverse engineering.

**Multimedia / deepfake**
- PRNU/EXIF tooling; academic detectors like **Gen-ConViT** (video), **AASIST** (audio), **NPR** (image) [ref. 26]; **C2PA / Content Credentials** for provenance [ref. 23].

**AI/LLM forensics & governance**
- **MITRE ATLAS** knowledge base; **OWASP LLM Top 10**; immutable/hash-chained audit-logging design patterns for agent traces [refs. 64, 65].

> **Handling reminder:** whichever tool you use, the discipline is the point — image first, hash to verify, work on the copy, document every step. A tool doesn't make you forensically sound; the process does.

---

## 8. Curated reading list

Grouped by where you want to go deeper. Full details in [References](#references).

**Start-here overviews**
- IBM, *What is digital forensics?* — clean branch taxonomy [ref. 4].
- ScienceDirect Topics, *Digital Forensics* — the multidisciplinary/subdomain framing [ref. 9].
- Open University OpenLearn, *Digital Forensics* — free course; good on principles and Locard [ref. 6].

**Standards (read the primary docs)**
- NIST SP 800-86 and ISO/IEC 27037 — start with the comparison paper [ref. 38], then the standards themselves.

**AI forensics — foundational**
- Marshall, Minnich, et al., *Founding the Domain of AI Forensics* (arXiv 1912.06497) — the taxonomy this whole Part 4 leans on [ref. 30].
- *SoK: State of the Art and Future Potential of AI in Digital Forensic Investigation* (arXiv 2012.01987) [ref. 14].

**Model forensics (Lens B)**
- *Model Forensics in AI-Native Wireless Networks* (arXiv 2605.14387) — the ballistics framing [ref. 29].
- *Machine Learning Model Attribution Challenge* (arXiv 2302.06716) — MITRE/HuggingFace [ref. 31].
- *Model Provenance via Model DNA* (arXiv 2308.02121) [ref. 34].

**Deepfake forensics (Lens C)**
- *Deepfake Media Forensics: Status and Future Challenges* (MDPI, 2025) — the FF4ALL survey [refs. 23, 24].
- *Deepfake-Eval-2024* (arXiv 2503.02857) — the reality-check benchmark [ref. 26].

**Agent/LLM forensics (Lens D)**
- *Incident Analysis for AI Agents* (arXiv 2508.14231) [ref. 71].
- Fortuna, *When the AI lies to its own logs* — forensic readiness for agents [ref. 68].
- OWASP Top 10 for LLM Applications; MITRE ATLAS [ref. 65].

**Anti-forensics**
- Rogers' five-category taxonomy — see the ASEC Lazarus case study [ref. 54] and the arXiv DF-vs-anti-DF survey (2103.17028) [ref. 63].

---

## References

Accessed for this document in July 2026. Where a source is a preprint or vendor page, treat claims accordingly; primary standards and peer-reviewed work are weighted higher.

1. PowerHouse Forensics — *7 Types of Digital Forensics.* https://powerhouseforensics.com/digital-forensics/types-of-digital-forensics/
2. Zenarmor — *An Introduction to Digital Forensics: Types and Techniques.* https://www.zenarmor.com/docs/network-security-tutorials/what-is-digital-forensics
3. Ensign InfoSecurity — *Digital Forensics: Key Concepts, Stages and Techniques.* https://www.ensigninfosecurity.com/cybersecurity-101/what-is-digital-forensics
4. IBM — *What is digital forensics?* https://www.ibm.com/think/topics/digital-forensics
5. *A Survey of Various Frameworks and Solutions in all Branches of Digital Forensics with a Focus on Cloud Forensics* (ResearchGate). https://www.researchgate.net/figure/Main-Branches-of-Digital-Forensics_fig1_335694535
6. The Open University, OpenLearn — *Digital forensics: 4.3 Different types of digital forensics.* https://www.open.edu/openlearn/science-maths-technology/digital-forensics/content-section-4.3
7. BlueVoyant — *Understanding Digital Forensics: Process, Techniques, and Tools.* https://www.bluevoyant.com/knowledge-center/understanding-digital-forensics-process-techniques-and-tools
8. *Digital Forensics in the Age of Smart Environments: A Survey* (arXiv 2305.09682). https://arxiv.org/pdf/2305.09682
9. ScienceDirect Topics — *Digital Forensics (overview).* https://www.sciencedirect.com/topics/computer-science/digital-forensics
10. *SoK: Understanding Anti-Forensics Concepts and Research Practices Across Forensic Subdomains* (arXiv). https://arxiv.org/pdf/2604.05770
11. Johns Hopkins (Washington DC) — *The future of forensics: How AI can transform investigations.* https://washingtondc.jhu.edu/news/ai-in-forensics/
12. Marymount University — *The Role of AI in Forensics.* https://marymount.edu/blog/the-role-of-ai-in-forensics/
13. *AI and Machine Learning Applications in Digital Forensics* (ResearchGate). https://www.researchgate.net/publication/403497290
14. *SoK: Exploring the State of the Art and the Future Potential of Artificial Intelligence in Digital Forensic Investigation* (arXiv 2012.01987). https://arxiv.org/pdf/2012.01987
15. *AI as a decision support tool in forensic image analysis* (PMC12046100). https://pmc.ncbi.nlm.nih.gov/articles/PMC12046100/
16. *Enhancing Cyber Forensics with AI and Machine Learning* (IJSSE / IIETA). https://www.iieta.org/download/file/fid/109199
17. *A comprehensive analysis of the role of AI and ML in modern digital forensics and incident response* (ScienceDirect). https://www.sciencedirect.com/science/article/pii/S2666281723001944
18. EC-Council — *AI and ML in Digital Forensics.* https://www.eccouncil.org/cybersecurity-exchange/cyber-talks/ai-and-ml-in-digital-forensics-the-future-of-forensic-investigations/
19. *A Comprehensive Analysis of the Role of AI and ML in Modern Digital Forensics and Incident Response* (arXiv 2309.07064). https://arxiv.org/pdf/2309.07064
20. Mixflow AI — *Data-Driven Forensic Techniques for AI Deepfake Detection in 2025.* https://mixflow.ai/blog/data-driven-forensic-techniques-ai-deepfake-detection-2025/
21. Soni, N. — *Deepfake Detection and Multimedia Forensics* (ARC Journal of Forensic Science, 2025). https://www.researchgate.net/publication/395329220
22. ACM MM 2025 — *1st Deepfake Forensics Workshop (DFF-2025) Proceedings.* https://dl.acm.org/doi/proceedings/10.1145/3746265
23. *Deepfake Media Forensics: Status and Future Challenges* (PMC11943306). https://pmc.ncbi.nlm.nih.gov/articles/PMC11943306/
24. *Deepfake Media Forensics: Status and Future Challenges* (MDPI, Journal of Imaging, 2025). https://www.mdpi.com/2313-433X/11/3/73
25. Frontiers in Big Data — *Detecting anti-forensic deepfakes with identity-aware multi-branch networks* (2025). https://www.frontiersin.org/journals/big-data/articles/10.3389/fdata.2025.1720525/full
26. *Deepfake-Eval-2024: A Multi-Modal In-the-Wild Benchmark* (arXiv 2503.02857). https://arxiv.org/pdf/2503.02857
27. *Unmasking digital deceptions: an integrative review of deepfake detection, multimedia forensics, and cybersecurity* (PMC12508882). https://pmc.ncbi.nlm.nih.gov/articles/PMC12508882/
28. *What Exactly is a Deepfake?* (arXiv 2510.22128). https://arxiv.org/pdf/2510.22128
29. *Model Forensics in AI-Native Wireless Networks: Taxonomy, Applications, and Case Study* (arXiv 2605.14387). https://arxiv.org/html/2605.14387
30. Marshall, Minnich, et al. — *Founding the Domain of AI Forensics* (arXiv 1912.06497). https://arxiv.org/pdf/1912.06497
31. Merkhofer, Chaudhari, Anderson, et al. — *Machine Learning Model Attribution Challenge* (arXiv 2302.06716). https://arxiv.org/pdf/2302.06716
32. *Techniques-Agnostic ML Classification Models for Forensically Relevant Glass Fragments* (PMC9832481). https://www.ncbi.nlm.nih.gov/pmc/articles/PMC9832481/
33. Zhang, Fang, Chang — *Domain Bridge: Generative model-based domain forensic for black-box models* (arXiv 2402.04640). https://arxiv.org/pdf/2402.04640
34. Mu, Wang, Zhang, et al. — *Model Provenance via Model DNA* (arXiv 2308.02121). https://arxiv.org/pdf/2308.02121
35. *DebugLM: Learning Traceable Training Data Provenance for LLMs* (arXiv 2603.17884). https://arxiv.org/pdf/2603.17884
36. *Who Generated This 3D Asset? Learning Source Attribution for Generative 3D Models* (arXiv 2605.18132). https://arxiv.org/pdf/2605.18132
37. *Tribuo: Machine Learning with Provenance in Java* (arXiv 2110.03022). https://arxiv.org/pdf/2110.03022
38. *Comparison Study of NIST SP 800-86 and ISO/IEC 27037 Standards* (Journal of Information Systems and Informatics, 2024). https://journal-isi.org/index.php/isi/article/view/717
39. TrueScreen — *Digital Evidence Preservation: Standards Compared.* https://truescreen.io/articles/digital-evidence-preservation-standards/
40. *Digital Forensic Investigation for Non-Volatile Memory Architecture (ISO/IEC 27037:2012 + NIST SP 800-86)* (ResearchGate). https://www.researchgate.net/publication/358791594
41. *Comparison Study of NIST SP 800-86 and ISO/IEC 27037* (Semantic Scholar PDF). https://pdfs.semanticscholar.org/4e14/e50e3ebb0618ee84a81e8dd5a46a0609747b.pdf
44. NIST SP 800-86 study notes (Obsidian Publish). https://publish.obsidian.md/addielamarr/NIST+Special+Publication+800-86
45. NC State — *Introduction to Forensic Science, Exam 1 Study Guide* (AAFS 11 sections). https://www.studocu.com/en-us/document/north-carolina-state-university/introduction-to-forensic-science/
46. EHS Library — *Forensic Science Careers* (AAFS General & Jurisprudence sections). https://sites.google.com/ellingtonschools.net/hs-library/libguides/science/forensic-science/forensic-science-careers
47. ScienceDirect Topics — *Forensic Sciences (overview).* https://www.sciencedirect.com/topics/agricultural-and-biological-sciences/forensic-sciences
48. Alliant University — *12 Different Types of Forensic Science.* https://www.alliant.edu/blog/the-different-types-of-forensic-science
49. National University — *What Are the Types of Forensic Science?* https://www.nu.edu/blog/what-are-the-types-of-forensic-science/
50. Wikipedia — *Forensic biology.* https://en.wikipedia.org/wiki/Forensic_biology
51. *Forensic Science Course Study Guide* (Frye v. United States, 1923). https://uploads-ssl.webflow.com/605fe570e5454a357d1e1811/60a182d2fb4903f538a456f2_SS-Forensic-Science.pdf
54. AhnLab ASEC — *Anti-Forensic Techniques Used By Lazarus Group* (Rogers' 5 categories). https://asec.ahnlab.com/en/48223/
55. Test-King — *The 8 Most Effective Anti-Forensics Techniques.* https://www.test-king.com/blog/avoiding-detection-the-8-most-effective-anti-forensics-techniques/
56. InfosecTrain — *Top 8 Anti-Forensics Techniques.* https://www.infosectrain.com/blog/top-8-anti-forensics-techniques
57. Wikipedia — *Anti–computer forensics.* https://en.wikipedia.org/wiki/Anti%E2%80%93computer_forensics
58. Hawk Eye Forensic — *Anti-Forensic Techniques: Concealing Digital Footprints.* https://hawkeyeforensic.com/anti-forensic-techniques-concealing-digital-footprints-in-the-cyber-age/
59. St. Cloud State — *Taxonomy for Anti-Forensics Techniques & Countermeasures.* https://repository.stcloudstate.edu/cgi/viewcontent.cgi?article=1145&context=msia_etds
60. DTIC — *Detection and Mitigation of Anti-Forensics.* https://apps.dtic.mil/sti/trecms/pdf/AD1069614.pdf
61. ScienceInsights — *What Is Anti-Forensics and How Do Investigators Detect It?* https://scienceinsights.org/what-is-anti-forensics-and-how-do-investigators-detect-it/
62. EC-Council — *Anti-Forensic Techniques Used to Cover Digital Footprints.* https://www.eccouncil.org/cybersecurity-exchange/computer-forensics/anti-forensic-techniques-used-to-cover-digital-footprints/
63. *Digital Forensics vs. Anti-Digital Forensics: Techniques, Limitations and Recommendations* (arXiv 2103.17028). https://arxiv.org/pdf/2103.17028
64. Armalo — *AI Agent Incident Forensics.* https://www.armalo.ai/learn/ai-agent-incident-forensics
65. Obsidian Security — *Prompt Injection Attacks: The Most Common AI Exploit in 2025* (OWASP LLM Top 10, MITRE ATLAS, NIST AI RMF, ISO 42001). https://www.obsidiansecurity.com/blog/prompt-injection
66. Sombra — *LLM Security Risks in 2026: Prompt Injection, RAG, and Shadow AI.* https://sombrainc.com/blog/llm-security-risks-2026
67. *LLM-driven Provenance Forensics for Threat Investigation and Detection (ProvSEEK)* (arXiv 2508.21323). https://arxiv.org/html/2508.21323v1
68. Fortuna, A. — *When the AI lies to its own logs.* https://andreafortuna.org/2026/05/04/when-ai-lies-to-its-own-logs-forensic-readiness/
69. *LogJack: Indirect Prompt Injection Through Cloud Logs Against LLM Debugging Agents* (arXiv 2604.15368). https://arxiv.org/pdf/2604.15368
70. *Cloud Investigation Automation Framework (CIAF): An AI-Driven Approach to Cloud Forensics* (arXiv 2510.00452). https://arxiv.org/pdf/2510.00452
71. *Incident Analysis for AI Agents* (arXiv 2508.14231). https://arxiv.org/pdf/2508.14231

---

*Forrest-Instintcs · forensics research · reading material, not a manifesto.*
*Compiled July 2026. Corrections and additions welcome — the AI-forensics sections especially will age fast.*
