/* Domain 5 — Security Program Management and Oversight (20%): Q-163 … Q-200 */
(function () {
  const { mcq, multi, order, match } = window.SECPLUS_Q;
  const E = 'Easy', M = 'Medium', H = 'Hard';

  match(163, 5, E, 'PBQ — Match each governance document to its description.', [
    ['High-level statement of management intent, e.g., "All data must be classified"', 'Policy', 'Mandatory, broad and rarely changes.'],
    ['Mandatory specific requirement, e.g., "Use AES-256 for data at rest"', 'Standard', 'Specific, measurable rules supporting a policy.'],
    ['Step-by-step instructions to onboard a new employee', 'Procedure', 'How to perform a task.'],
    ['Recommended (optional) best practice advice', 'Guideline', 'Flexible, non-mandatory.'],
  ], [], 'Policy → standard → procedure → guideline, from most general to most specific (guidelines are optional).');

  match(164, 5, M, 'PBQ — Match each data role to its responsibility.', [
    ['Senior executive accountable for a data set and its classification', 'Data owner', 'Accountable; decides classification and access.'],
    ['IT team that backs up, stores and secures the data day to day', 'Data custodian', 'Implements the owner\'s requirements.'],
    ['Organization that decides why and how personal data is processed (GDPR)', 'Data controller', 'Determines purposes and means.'],
    ['Payroll vendor that processes data on the company\'s behalf', 'Data processor', 'Acts on the controller\'s instructions.'],
    ['Customer whose personal data is collected', 'Data subject', 'The individual the data describes.'],
  ], [], 'Ownership/accountability versus custodianship/operation is a common exam distinction.');

  mcq(165, 5, E, 'Which document defines measurable performance levels a vendor must meet, such as 99.9% uptime and a four-hour response time?',
    ['Service level agreement (SLA)', 'Defines measurable service targets and penalties.'],
    [['Non-disclosure agreement (NDA)', 'Protects confidential information.'],
     ['Memorandum of understanding (MOU)', 'A non-binding statement of intent.'],
     ['Business partners agreement (BPA)', 'Defines a partnership relationship.']]);

  match(166, 5, M, 'PBQ — Match each agreement type to its purpose.', [
    ['Overall terms for all future engagements with a vendor', 'MSA', 'Master service agreement.'],
    ['Specific deliverables, timeline and cost for one project', 'SOW/Work order', 'Statement of work under an MSA.'],
    ['Keeps shared confidential information private', 'NDA', 'Non-disclosure agreement.'],
    ['Informal, non-binding statement of shared goals', 'MOU', 'Memorandum of understanding.'],
    ['More formal agreement defining each party\'s responsibilities', 'MOA', 'Memorandum of agreement.'],
    ['Uptime and response targets', 'SLA', 'Service level agreement.'],
  ], [], 'Vendor management combines due diligence, the right contract type and ongoing monitoring.');

  mcq(167, 5, M, 'A company wants to be able to inspect a cloud vendor\'s security controls whenever needed. Which contract clause should be included?',
    ['Right-to-audit clause', 'Grants permission to audit the vendor.'],
    [['Non-compete clause', 'Restricts competition.'],
     ['Force majeure clause', 'Excuses performance in extraordinary events.'],
     ['Indemnification clause', 'Allocates liability; it does not grant audit access.']]);

  mcq(168, 5, H, 'Before onboarding a new payroll provider, the security team reviews its SOC 2 Type II report, penetration test summary and questionnaire answers. What is this activity?',
    ['Third-party/vendor risk assessment (due diligence)', 'Evaluating vendor security before engagement.'],
    [['Internal audit', 'Audits the organization itself.'],
     ['Penetration test', 'Active testing performed by the assessor.'],
     ['Business impact analysis', 'Analyzes impact of losing processes.']],
    'SOC 2 Type I describes control design at a point in time; Type II tests operating effectiveness over a period.');

  mcq(169, 5, E, 'An asset worth $200,000 would be 25% damaged by a flood. What is the single loss expectancy?',
    ['$50,000', 'SLE = AV × EF = 200,000 × 0.25.'],
    [['$200,000', 'That is the asset value.'],
     ['$25,000', 'Incorrect calculation.'],
     ['$500,000', 'Incorrect calculation.']]);

  mcq(170, 5, M, 'SLE is $40,000 and the event is expected once every four years. What is the ALE?',
    ['$10,000', 'ALE = SLE × ARO = 40,000 × 0.25.'],
    [['$160,000', 'Multiplied by 4 instead of 0.25.'],
     ['$40,000', 'That is the SLE.'],
     ['$4,000', 'Incorrect ARO.']]);

  mcq(171, 5, H, 'ALE for data center outages is $120,000. A redundant power system costs $30,000 per year and reduces ALE to $20,000. What is the annual value of the control?',
    ['$70,000', 'Value = ALE before − ALE after − annual cost = 120,000 − 20,000 − 30,000.'],
    [['$100,000', 'Forgot to subtract the control cost.'],
     ['$90,000', 'Subtracted only the control cost.'],
     ['$30,000', 'That is the cost.']]);

  match(172, 5, M, 'PBQ — Match each scenario to the risk response strategy.', [
    ['Buy cyber insurance to cover breach costs', 'Transfer', 'Shifts financial impact to a third party.'],
    ['Implement MFA to reduce account takeover', 'Mitigate', 'Reduces likelihood or impact.'],
    ['Stop offering a risky legacy service', 'Avoid', 'Eliminates the activity causing the risk.'],
    ['Document a low risk and take no action', 'Accept', 'Risk is within appetite.'],
    ['Formal waiver for a system that cannot meet policy until next year', 'Exception/Exemption', 'A form of acceptance with expiry and approval.'],
  ], [], 'Risk can be mitigated, transferred, avoided or accepted; it can never be reduced to zero.');

  mcq(173, 5, M, 'Which document lists identified risks, their owners, likelihood, impact, and treatment status?',
    ['Risk register', 'Central tracking of risks.'],
    [['Risk appetite statement', 'Defines how much risk is acceptable.'],
     ['Incident report', 'Records a specific incident.'],
     ['Asset inventory', 'Lists assets.']]);

  mcq(174, 5, H, 'The board states the organization will accept moderate risk to pursue rapid growth, but no risk to regulatory compliance. What does this describe?',
    ['Risk appetite', 'The level and type of risk the organization is willing to pursue.'],
    [['Residual risk', 'Risk remaining after controls.'],
     ['Inherent risk', 'Risk before controls.'],
     ['Risk transference', 'Shifting risk to a third party.']]);

  mcq(175, 5, M, 'Risk remaining after controls have been applied is called:',
    ['Residual risk', 'What is left after treatment.'],
    [['Inherent risk', 'Before any controls.'],
     ['Control risk', 'Risk that a control fails.'],
     ['Risk tolerance', 'Acceptable deviation from appetite.']]);

  mcq(176, 5, M, 'Which assessment uses ratings such as "High, Medium, Low" based on expert judgment rather than monetary values?',
    ['Qualitative risk assessment', 'Uses descriptive scales.'],
    [['Quantitative risk assessment', 'Uses numbers such as ALE.'],
     ['Penetration test', 'Technical testing.'],
     ['Gap analysis', 'Compares to a target state.']]);

  match(177, 5, H, 'PBQ — Match each business continuity metric to its definition.', [
    ['Maximum acceptable time to restore a process', 'RTO', 'Recovery time objective.'],
    ['Maximum acceptable data loss measured in time', 'RPO', 'Recovery point objective; drives backup frequency.'],
    ['Average time to repair a failed component', 'MTTR', 'Mean time to repair.'],
    ['Average time a repairable system runs between failures', 'MTBF', 'Mean time between failures; reliability.'],
  ], ['ALE'], 'If backups run every 4 hours, the best achievable RPO is 4 hours.');

  mcq(178, 5, M, 'Which analysis identifies critical business functions, the impact of their disruption and recovery priorities?',
    ['Business impact analysis (BIA)', 'Determines RTO/RPO and priorities.'],
    [['Vulnerability scan', 'Finds technical weaknesses.'],
     ['Root cause analysis', 'Explains why an incident happened.'],
     ['Due care review', 'Not a standard analysis.']]);

  mcq(179, 5, H, 'A database must lose no more than 15 minutes of transactions. Nightly backups are currently used. What should change?',
    ['Implement replication/log shipping or backups at least every 15 minutes to meet the RPO', 'RPO dictates maximum data loss; nightly backups allow up to 24h loss.'],
    [['Shorten the RTO', 'RTO is about time to restore, not data loss.'],
     ['Buy a faster server', 'Does not change backup frequency.'],
     ['Move to a cold site', 'Increases recovery time.']]);

  mcq(180, 5, E, 'Under GDPR, how long does a controller have to notify the supervisory authority of a personal data breach (where feasible)?',
    ['72 hours', 'Article 33 requires notification without undue delay and within 72 hours.'],
    [['24 hours', 'Not the GDPR requirement.'],
     ['30 days', 'Too long for GDPR.'],
     ['60 days', 'That is a HIPAA outer limit for individual notice.']]);

  mcq(181, 5, M, 'A customer asks a company to delete all personal data it holds about them. Which right is the customer exercising under GDPR?',
    ['Right to be forgotten (erasure)', 'Article 17.'],
    [['Right to portability', 'Receiving data in a reusable format.'],
     ['Right to rectification', 'Correcting inaccurate data.'],
     ['Right to object', 'Objecting to processing.']]);

  match(182, 5, M, 'PBQ — Match each regulation or framework to its focus.', [
    ['Payment card data security', 'PCI DSS', 'Industry standard for cardholder data.'],
    ['Protected health information in the US', 'HIPAA', 'US healthcare privacy and security.'],
    ['Financial reporting controls for US public companies', 'SOX', 'Sarbanes-Oxley.'],
    ['EU personal data protection', 'GDPR', 'EU privacy regulation.'],
    ['Information security management system certification', 'ISO/IEC 27001', 'International ISMS standard.'],
    ['Voluntary US framework: Identify, Protect, Detect, Respond, Recover, Govern', 'NIST CSF', 'Cybersecurity Framework 2.0 added Govern.'],
  ], ['FERPA'], 'Know which regulation applies to which industry and data type.');

  mcq(183, 5, M, 'Which consequence of non-compliance could prevent a merchant from processing credit card payments?',
    ['Loss of license/contractual ability to process cards', 'Card brands and acquirers can revoke processing ability.'],
    [['Higher electricity bills', 'Unrelated.'],
     ['Faster audits', 'Not a consequence.'],
     ['Automatic encryption', 'Not a consequence.']]);

  mcq(184, 5, E, 'An auditor hired from outside the organization reviews controls and provides an opinion to regulators. What type of audit is this?',
    ['External audit', 'Performed by an independent third party.'],
    [['Internal audit', 'Performed by the organization\'s own audit function.'],
     ['Self-assessment', 'Performed by the control owners.'],
     ['Tabletop', 'A discussion exercise.']]);

  mcq(185, 5, M, 'Management formally signs a statement confirming that controls are operating effectively. What is this called?',
    ['Attestation', 'A formal declaration of control status.'],
    [['Remediation', 'Fixing issues.'],
     ['Exemption', 'Approved deviation from policy.'],
     ['Benchmarking', 'Comparing to peers.']]);

  match(186, 5, M, 'PBQ — Match each reconnaissance activity to its type.', [
    ['Reviewing job postings and DNS records found via search engines', 'Passive reconnaissance', 'No direct interaction with target systems.'],
    ['Running nmap against the target\'s public IPs', 'Active reconnaissance', 'Directly probes target systems.'],
    ['Reading the company\'s LinkedIn employee list', 'Passive reconnaissance', 'Public OSINT.'],
    ['Banner grabbing on port 25 of the mail server', 'Active reconnaissance', 'Connects to the target.'],
  ], [], 'Active recon can be detected by the target; passive recon generally cannot.');

  mcq(187, 5, M, 'A security awareness team sends simulated phishing emails and tracks who clicks. What is the PRIMARY goal?',
    ['Measure and improve user resilience with targeted training', 'Simulations provide metrics and teachable moments.'],
    [['Punish employees who click', 'Punitive approaches reduce reporting.'],
     ['Replace email filtering', 'Training complements, not replaces, technical controls.'],
     ['Collect user passwords', 'Simulations should not harvest real credentials.']]);

  multi(188, 5, M, 'Which TWO behaviors should security awareness training teach users to recognize as anomalous? (Choose two.)',
    [['Unexpected MFA prompts the user did not initiate', 'Correct. May indicate a password compromise and MFA fatigue attack.'],
     ['Urgent requests to bypass normal payment procedures', 'Correct. Classic BEC indicator.']],
    [['Monthly scheduled password reminder from IT portal', 'Expected and routine.'],
     ['Calendar invite for the weekly team meeting', 'Normal.'],
     ['Approved software update notifications', 'Expected.']]);

  mcq(189, 5, E, 'What should a user do FIRST after realizing they entered credentials on a phishing site?',
    ['Report it to the security team immediately (and change the password as instructed)', 'Quick reporting enables containment such as session revocation.'],
    [['Wait to see if anything happens', 'Delays response.'],
     ['Delete the email and say nothing', 'Hides the incident.'],
     ['Forward the link to colleagues to check', 'Spreads the threat.']]);

  mcq(190, 5, H, 'A board-level committee sets security strategy, approves policies and receives risk reports, while an operational team implements controls. What does this structure represent?',
    ['Security governance (centralized oversight with separation from operations)', 'Governance sets direction and oversight; management executes.'],
    [['Incident response', 'Handles incidents.'],
     ['Change management', 'Approves changes.'],
     ['Federation', 'Identity trust.']]);

  mcq(191, 5, M, 'Which metric would a security program MOST likely use as a key risk indicator (KRI)?',
    ['Percentage of critical vulnerabilities past remediation SLA', 'Signals increasing exposure before an incident occurs.'],
    [['Number of office plants', 'Irrelevant.'],
     ['Total employees hired this year', 'Not a risk indicator by itself.'],
     ['Color of the SOC dashboard', 'Irrelevant.']]);

  order(192, 5, M, 'PBQ — Arrange the risk management process.', [
    ['Identify assets and threats', 'Know what you are protecting and from what.'],
    ['Assess likelihood and impact', 'Qualitative or quantitative analysis.'],
    ['Select a treatment (mitigate, transfer, avoid, accept)', 'Decide how to respond.'],
    ['Implement controls', 'Apply the chosen treatment.'],
    ['Monitor and report residual risk', 'Risk changes over time.'],
  ], 'Risk management is continuous; reassess when the environment changes.');

  mcq(193, 5, H, 'A vendor\'s software library is used in your product. The vendor stops maintaining it. Which practice BEST helps you track this supply chain risk?',
    ['Maintain a software bill of materials (SBOM) and monitor component lifecycle/vulnerabilities', 'An SBOM shows every component so unmaintained ones can be flagged.'],
    [['Ignore it until a CVE is published', 'Reactive and risky.'],
     ['Rely on the vendor\'s marketing page', 'Not authoritative.'],
     ['Remove all third-party code', 'Usually impractical.']]);

  mcq(194, 5, M, 'Which privacy concept means collecting only the personal data needed for a specific purpose?',
    ['Data minimization', 'Collect and keep only what is required.'],
    [['Data sovereignty', 'Jurisdiction.'],
     ['Data retention', 'How long data is kept.'],
     ['Data aggregation', 'Combining data sets.']]);

  mcq(195, 5, E, 'Which type of penetration test is performed by the organization\'s own staff rather than an outside firm?',
    ['Internal (first-party) assessment', 'Conducted by in-house teams.'],
    [['Third-party audit', 'Performed by an independent external party.'],
     ['Regulatory examination', 'Performed by a regulator.'],
     ['Bug bounty', 'Performed by external researchers.']]);

  mcq(196, 5, M, 'An organization performs ongoing monitoring of a vendor after onboarding. Which activity is MOST appropriate?',
    ['Periodic review of the vendor\'s security posture, incidents and SLA performance', 'Vendor risk changes over time.'],
    [['Delete the vendor contract after signing', 'Removes the basis for oversight.'],
     ['Share all admin passwords with the vendor', 'Violates least privilege.'],
     ['Stop collecting vendor reports', 'Removes visibility.']]);

  mcq(197, 5, H, 'A company processes EU residents\' data in a US data center. Which concern is MOST relevant?',
    ['Cross-border data transfer requirements (e.g., adequacy decisions or standard contractual clauses)', 'GDPR restricts transfers outside the EU without safeguards.'],
    [['US daylight saving time', 'Irrelevant.'],
     ['Power voltage differences', 'Irrelevant to compliance.'],
     ['Faster network latency', 'Not a compliance concern.']]);

  mcq(198, 5, M, 'Which document should employees sign confirming they understand what they may and may not do with company IT resources?',
    ['Acceptable use policy (AUP)', 'Defines permitted use of systems.'],
    [['Incident response plan', 'For handling incidents.'],
     ['Disaster recovery plan', 'For restoring IT after disasters.'],
     ['Data retention schedule', 'For how long to keep records.']]);

  multi(199, 5, H, 'Which TWO controls help enforce separation of duties in a finance department? (Choose two.)',
    [['The person who creates a vendor cannot also approve payments to it', 'Correct. Splits critical steps between people.'],
     ['Wire transfers above $10,000 require two different approvers', 'Correct. Dual control/two-person integrity.']],
    [['Mandatory vacation for all staff', 'Detective control for fraud, but not separation of duties itself.'],
     ['Job rotation every year', 'Related, but different from separating duties within a process.'],
     ['Longer passwords for finance users', 'Authentication strength.']]);

  mcq(200, 5, M, 'Why do organizations require mandatory vacation for staff in sensitive roles?',
    ['Another person performs the duties, which can reveal fraud that needs constant concealment', 'A detective control that exposes ongoing schemes.'],
    [['To reduce payroll costs', 'Not a security purpose.'],
     ['To enforce MFA', 'Unrelated.'],
     ['To meet password expiration rules', 'Unrelated.']]);
})();
