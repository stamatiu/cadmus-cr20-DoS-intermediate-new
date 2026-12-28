#!/usr/bin/env python3
"""Guided, trainee-authored Markdown notes for CADMUS CR20 (run on SIEM).

The questions guide interpretation but do not create answers or replace evidence.
Run after evidence.py sync; export the evidence ZIP when notes are complete.
"""
import argparse
import json
import socket
from pathlib import Path

# Each prompt is tied to the learning objectives and the actual records available
# in this sandbox. These are questions, never fabricated results or model answers.
GUIDANCE = {
    'CR-DOS-01': {
        'baseline.md': (
            'The baseline client and controlled application responses',
            'Read observations.md, client results, Zeek HTTP/connection records and the actual Kibana UTC interval.',
            [
                'When and for how long was normal traffic observed (UTC), and which RUNID identifies it?',
                'Which HTTP responses and response times did the normal search client actually observe?',
                'Which 404 and deliberately generated /demo-error 500 did you see, and why is the planned 500 not an unexpected outage?',
                'What do the PCAP/Zeek HTTP and connection observations support, and what part of the traffic might be missing?',
                'What is your measured normal-service baseline, citing specific records or searches?'
            ]
        ),
        'evidence.md': (
            'Baseline dashboards and defensible evidence',
            'Inspect Kibana Status Codes, Top IPs/Paths, Rate & Latency, and the saved CR-DOS-01-RUNID-Baseline search.',
            [
                'What was the exact UTC time interval, RUNID filter and saved-search name?',
                'Which actual counts, source addresses, paths, status codes and latency observations support your conclusion?',
                'How do the Kibana findings compare with the original HTTP and Zeek records?',
                'Which screenshots did you save locally? Give their filenames and the query/time interval they show.',
                'What cannot be inferred reliably from these measurements or partial captures?'
            ]
        ),
    },
    'CR-DOS-02': {
        'attack.md': (
            'Controlled incident traffic and its effect on service',
            'Inspect the separate traffic-generator summaries, independent ordinary-client results and original web records.',
            [
                'Which two controlled attack experiments were run, with what RUNID, parameters and actual UTC intervals?',
                'What request rates, HTTP statuses, error patterns and delays appeared in each experiment?',
                'How did ordinary-user search results behave during each experiment?',
                'Which actual measurements distinguish the two patterns, rather than relying on the exercise labels?',
                'What data gaps or other explanations should limit your conclusions?'
            ]
        ),
        'indicators.md': (
            'Attack indicators supported by actual evidence',
            'Compare WAF access records, source/path patterns, Zeek records and Kibana Discover results.',
            [
                'Which measurable indicators suggest abnormal request volume or application impact?',
                'Which sources, target paths, response codes and UTC periods support each indicator?',
                'Which observations distinguish harmful traffic from legitimate demand, and which do not?',
                'Which record, saved search, or captured packet supports each key claim?',
                'What risk of false positives and false negatives remains?'
            ]
        ),
        'evidence.md': (
            'Detection evidence and saved searches',
            'Inspect saved TopSources, TargetPaths and Errors searches, with actual RUNID filters and UTC intervals.',
            [
                'Which three saved-search names did you create, and what filters/time intervals do they contain?',
                'What do the searches establish about source dominance, target function and response behavior?',
                'Which screenshot filenames document these observations?',
                'What cross-check did you perform against original WAF/Zeek records or the independent client?',
                'What might be mistakenly classified as an attack, or missed entirely?'
            ]
        ),
    },
    'CR-DOS-03': {
        'tuning.md': (
            'Comparable baseline and rate-limited measurements',
            'Inspect independent legitimate-client results, bounded load results, per-run timestamps and stored WAF configuration changes.',
            [
                'Which same traffic parameters and time windows did you use before and after rate limiting?',
                'What actual legitimate-client availability, status codes and latency did you measure in both cases?',
                'Which HTTP 429 results and settings demonstrate rate-control action?',
                'Which records identify the applied settings and their effective UTC time?',
                'What trade-off or possible harm to legitimate users remains?'
            ]
        ),
        'controls.md': (
            'Content inspection and protection decisions',
            'Examine modsecurity-audit.jsonl, WAF configuration records and the harmless controlled rule test.',
            [
                'What was the ModSecurity setting during detection-only and blocking tests, and when was each applied?',
                'What did the original audit record show about the harmless test request and triggered rule?',
                'Which actual HTTP responses demonstrate detection-only behavior versus blocking?',
                'How is HTTP 403 content blocking different from HTTP 429 rate limiting in these records?',
                'What protection/false-positive limitations remain under the tested conditions?'
            ]
        ),
        'comparison.md': (
            'Evidence-backed before/after comparison',
            'Use the metrics reports, original web-access and WAF audit records, coverage metadata and legitimate-client observations.',
            [
                'Which runs, comparable parameters and exact UTC intervals form the comparison?',
                'What numerical changes occurred in ordinary-user success, latency, errors and enforcement responses?',
                'Which specific log files, captured records, or calculations establish the comparison?',
                'Are any WAF rows omitted or truncated according to waf-log-coverage.json?',
                'Which control would you retain or revise, and why does the evidence support that choice?'
            ]
        ),
    },
    'CR-DOS-04': {
        'triage.md': (
            'Initial investigation and escalation',
            'Inspect actual incident records, initial service checks, attack observations and timestamps.',
            [
                'When did the incident become observable and what was the first reliable indicator (UTC)?',
                'Which services, user functions and legitimate-client outcomes were affected?',
                'Which evidence supports your initial severity and incident classification?',
                'What information was uncertain at the beginning, and which additional checks addressed it?',
                'What response priorities and escalation would you select based on the observed impact?'
            ]
        ),
        'response.md': (
            'Response decisions and measured recovery',
            'Inspect timeline.csv, event logs, mitigation change records, independent-client results and final service checks.',
            [
                'Which containment/mitigation actions actually occurred, and at what UTC times?',
                'What was the evidence-based reason for each action and what were its limitations?',
                'How did ordinary-client status and latency change after mitigation?',
                'What independent evidence supports a recovery claim (or shows incomplete recovery)?',
                'What follow-up or monitoring would you recommend?'
            ]
        ),
        'indicators.md': (
            'Incident indicators and links to evidence',
            'Use original event, access, Zeek and WAF records and the generated timeline.',
            [
                'Which indicators did you confirm, with timestamps, affected assets and sources?',
                'For each indicator, which original record path or dashboard filter supports it?',
                'Which indicators were suspected but not confirmed, and why?',
                'How do you distinguish incident activity from ordinary demand or teaching signals?',
                'Which collection gaps reduce confidence in your assessment?'
            ]
        ),
    },
    'CR-DOS-05': {
        'metrics.md': (
            'Measured comparison across three practice rounds',
            'Read rounds.csv and the original r1/r2/r3 results, with parent RUNID used for collection/export.',
            [
                'Which three run identifiers (RUNID-r1, RUNID-r2, RUNID-r3) and actual UTC windows were used?',
                'What were the observed detection, control, effective mitigation and recovery times for each round?',
                'Which durations did you calculate, from which timestamp pairs, and with what missing values?',
                'How did legitimate-client success or latency differ across rounds?',
                'Which original per-round evidence supports the comparison, and what is not comparable?'
            ]
        ),
        'lessons.md': (
            'Operational lessons from three measured rounds',
            'Use rounds.csv, metrics.md, original observations and service impact in all three rounds.',
            [
                'What worked best and worst in each of the three rounds, based on actual results?',
                'What five specific lessons can you justify with a measured result or original record?',
                'How did defender choices affect ordinary users as well as abnormal traffic?',
                'Which procedure would you change for the next round, and how would you test the change?',
                'What limitations, missing timestamps or inconsistent conditions qualify your lessons?'
            ]
        ),
    },
    'CR-DOS-06': {
        'runbook.md': (
            'Evidence-grounded incident response runbook',
            'Review the full mixed-incident sequence, initial checks, control records and legitimate-user observations.',
            [
                'What conditions trigger each step of your response, and what evidence must the analyst inspect?',
                'Who should assess, contain, verify and document the incident, and in what order?',
                'Which control and service-health checks must precede and follow mitigation?',
                'Which explicit criteria demonstrate recovery of legitimate-user service?',
                'What logs, UTC times and decisions must be preserved for later review?'
            ]
        ),
        'evidence.md': (
            'Capstone observations and limits',
            'Inspect timeline.csv, original incident and WAF/Zeek records, measured service effects and relevant Kibana views.',
            [
                'What happened during the mixed incident, according to actual UTC records?',
                'Which indicators and measurements justify the chosen diagnosis and mitigation?',
                'What happened to ordinary-user success and latency during response and recovery?',
                'Which original files and screenshots prove your most important claims?',
                'What remained unobserved or uncertain, including any WAF collection limits?'
            ]
        ),
        'report-outline.md': (
            'Structure for the final individual incident report',
            'Use the six evidence ZIPs and the incident-report template, not invented results.',
            [
                'What is the short incident summary and the main service impact?',
                'Which real events, decisions and UTC times belong in the report timeline?',
                'Which measurements and files support your conclusions about mitigation and recovery?',
                'What alternatives, trade-offs and evidence limitations must be acknowledged?',
                'Which references to the six stage ZIPs and browser screenshots will you include?'
            ]
        ),
    }
}

GENERATED = {
    'CR-DOS-01': {'health.md': 'This file is created and overwritten by evidence.py sync/export. Inspect it using cat or less; write your interpretation in baseline.md or evidence.md instead.'},
    'CR-DOS-04': {'timeline.csv': 'Generated from collected events. Inspect/review with a text editor; notes.py only writes Markdown notes.'},
    'CR-DOS-05': {'rounds.csv': 'Generated from collected records. Inspect/review with a text editor; notes.py only writes Markdown notes.'},
    'CR-DOS-06': {'timeline.csv': 'Generated from collected events. Inspect/review with a text editor; notes.py only writes Markdown notes.'},
}


def main():
    p = argparse.ArgumentParser(description='Guided personal evidence notes on the SIEM machine')
    p.add_argument('--stage', choices=sorted(GUIDANCE), required=True)
    p.add_argument('--file', help='Markdown note filename for the selected stage')
    p.add_argument('--list-files', action='store_true', help='Show note files and generated files for the stage')
    p.add_argument('--show-guide', action='store_true', help='Show questions without opening the editor')
    a = p.parse_args()
    if socket.gethostname().split('.')[0] != 'siem':
        p.error('Write the assessment notes on the SIEM machine.')
    spec = json.loads(Path(__file__).with_name('stage_checks.json').read_text(encoding='utf-8'))
    if a.stage not in spec:
        p.error('Unknown exercise stage in stage_checks.json.')
    expected = {x['file'] for x in spec[a.stage]['tasks']}
    extra = {'CR-DOS-04': {'indicators.md'}, 'CR-DOS-06': {'report-outline.md'}}
    supported = set(GUIDANCE[a.stage]) | set(GENERATED.get(a.stage, {}))
    if not supported.issubset(expected | extra.get(a.stage, set())):
        p.error('Note guidance and the installed stage specifications disagree. Contact the organizer.')
    if a.list_files:
        print('Editable notes for '+a.stage+':')
        for filename in sorted(GUIDANCE[a.stage]):print('  '+filename)
        for filename, reason in sorted(GENERATED.get(a.stage, {}).items()):
            print('Automatically collected/generated: '+filename+' — '+reason)
        return 0
    if not a.file:
        p.error('Provide --file NOTE.md or use --list-files.')
    if a.file in GENERATED.get(a.stage, {}):
        p.error(GENERATED[a.stage][a.file])
    if a.file not in GUIDANCE[a.stage]:
        p.error('Invalid note filename for this exercise. Use --list-files to see the valid names.')
    title, sources, questions = GUIDANCE[a.stage][a.file]
    path = Path.home()/'evidence'/a.stage/a.file
    print('\n'+a.stage+' / '+a.file+' — '+title)
    print('Inspect first: '+sources)
    print('\nAnswer these questions in your own words, using observed values and UTC times:')
    for idx, question in enumerate(questions,1):
        print('  '+str(idx)+'. '+question)
    print('\nInclude the real RUNID, evidence paths, and screenshot names where relevant.')
    print('Do not invent values. If evidence is missing, describe the uncertainty.')
    print('Notes are saved as: '+str(path))
    if a.show_guide:
        return 0
    if path.is_file():print('Existing note found. New text will be APPENDED, not substituted. Use nano to edit earlier text.')
    print('\nType your explanatory paragraphs below. End with a line containing only a dot (.).')
    lines = []
    while True:
        try:line = input()
        except EOFError:break
        if line == '.':break
        lines.append(line)
    if any(line.strip() for line in lines):
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('a',encoding='utf-8') as f:f.write('\n'.join(lines)+'\n')
        print('Your note was saved in '+str(path))
        print('Review with: cat '+str(path))
    else:
        print('No text entered; no file was created or changed.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
