"""Speak the walkthrough's narration with Kokoro, an open-source voice model, on the CI runner.

Input: demo/narration.json, a list of beats {"id", "text"}, and the walkthrough data whose "facts" fill
the numbers in the text, so the voice always matches the scans. The page shows the same text as captions.
Output: one MP3 per beat plus manifest.json with each clip's duration, so the page can time its steps.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

import numpy as np
import soundfile as sf
from kokoro import KPipeline

RATE = 24_000
_DIGITS = "zero one two three four five six seven eight nine".split()


def _words(number: str) -> str:
    return " ".join(_DIGITS[int(d)] for d in number)


# How the voice should say names and codes that are written differently on screen.
SPOKEN = [
    (re.compile(r"\bADHICS\b"), "[ADHICS](/ˈædhɪks/)"),
    (re.compile(r"\bme-central-1\b"), "M E central one"),
    (re.compile(r"\beu-west-1\b"), "E U west one"),
    (re.compile(r"\b([A-Z]{2}) (\d+)\.(\d+)\b"),
     lambda m: f"{' '.join(m.group(1))} {_words(m.group(2))} point {_words(m.group(3))}"),
    (re.compile(r"\b(CSV|OCSF|SCP|EBS|RDS|TLS|KMS|IAM|AWS|MUK|API|EMR)\b"), lambda m: " ".join(m.group(1))),
    (re.compile(r"\bemr-prod\b"), "E M R prod"),
    (re.compile(r"multi-AZ"), "multi A Z"),
]


def spoken(text: str) -> str:
    for pattern, replacement in SPOKEN:
        text = pattern.sub(replacement, text)
    return text
GAP = np.zeros(int(RATE * 0.25), dtype=np.float32)  # a short breath at the end of each beat


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--narration", type=Path, required=True)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--voice", default="af_heart")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    pipeline = KPipeline(lang_code="a", repo_id="hexgrad/Kokoro-82M")
    manifest = []
    facts = json.loads(args.data.read_text(encoding="utf-8"))["facts"]
    for beat in json.loads(args.narration.read_text(encoding="utf-8")):
        say = spoken(beat["text"].format(**facts))
        chunks = [np.asarray(audio, dtype=np.float32) for _, _, audio in pipeline(say, voice=args.voice, speed=1.0)]
        audio = np.concatenate([*chunks, GAP])
        wav = args.out / f"{beat['id']}.wav"
        sf.write(wav, audio, RATE)
        mp3 = wav.with_suffix(".mp3")
        subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-i", str(wav), "-codec:a", "libmp3lame",
                        "-b:a", "64k", "-ac", "1", str(mp3)], check=True)
        wav.unlink()
        manifest.append({"id": beat["id"], "seconds": round(len(audio) / RATE, 2), "said": say})
        print(f"{beat['id']}: {manifest[-1]['seconds']}s")
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print(f"total {round(sum(b['seconds'] for b in manifest) / 60, 1)} min")


if __name__ == "__main__":
    main()
