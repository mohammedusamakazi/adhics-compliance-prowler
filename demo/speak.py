"""Speak the walkthrough's narration.

Input: demo/narration.json, a list of beats {"id", "text"}, and the walkthrough data whose "facts" fill
the numbers in the text, so the voice always matches the scans. The page shows the same text as captions.
Output: one MP3 per beat plus manifest.json with each clip's duration, so the page can time its steps.

Engines:
  google  Google Cloud Text-to-Speech, Chirp 3 HD, Indian English (needs GOOGLE_TTS_API_KEY). Default voice
          en-IN-Chirp3-HD-Charon; set --voice to try another.
  kokoro  Kokoro, an open-source model that runs on the runner. Used for drafts when no key is set.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import urllib.request
from pathlib import Path

_DIGITS = "zero one two three four five six seven eight nine".split()


def _words(number: str) -> str:
    return " ".join(_DIGITS[int(d)] for d in number)


# How the voice should say names and codes that are written differently on screen.
COMMON = [
    (re.compile(r"\bme-central-1\b"), "M E central one"),
    (re.compile(r"\beu-west-1\b"), "E U west one"),
    (re.compile(r"\b([A-Z]{2}) (\d+)\.(\d+)\b"),
     lambda m: f"{' '.join(m.group(1))} {_words(m.group(2))} point {_words(m.group(3))}"),
    (re.compile(r"\b(MUK|EMR)\b"), lambda m: " ".join(m.group(1))),
    (re.compile(r"\bemr-prod\b"), "E M R prod"),
    (re.compile(r"multi-AZ"), "multi A Z"),
]
ENGINE_RULES = {
    "google": [(re.compile(r"\bADHICS\b"), "Ad-hicks"), (re.compile(r"\bCSV\b"), "C S V")],
    "kokoro": [(re.compile(r"\bADHICS\b"), "[ADHICS](/ˈædhɪks/)"),
               (re.compile(r"\b(CSV|OCSF|SCP|EBS|RDS|TLS|KMS|IAM|AWS|API)\b"), lambda m: " ".join(m.group(1)))],
}


def spoken(text: str, engine: str) -> str:
    text = re.sub(r"\badhics[ _]?2\.0\b", "ADHICS two point oh", text)
    for pattern, replacement in [*ENGINE_RULES[engine], *COMMON]:
        text = pattern.sub(replacement, text)
    return text


def google_mp3(text: str, voice: str, path: Path) -> None:
    body = {"input": {"text": text},
            "voice": {"languageCode": voice.split("-Chirp")[0], "name": voice},
            "audioConfig": {"audioEncoding": "MP3", "sampleRateHertz": 24000}}
    request = urllib.request.Request("https://texttospeech.googleapis.com/v1/text:synthesize",
                                     data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json",
                                              "X-Goog-Api-Key": os.environ["GOOGLE_TTS_API_KEY"]})
    with urllib.request.urlopen(request, timeout=60) as response:
        path.write_bytes(base64.b64decode(json.load(response)["audioContent"]))


class Kokoro:
    def __init__(self):
        from kokoro import KPipeline
        self.pipeline = KPipeline(lang_code="a", repo_id="hexgrad/Kokoro-82M")

    def mp3(self, text: str, voice: str, path: Path) -> None:
        import numpy as np
        import soundfile as sf
        audio = np.concatenate([np.asarray(a, dtype=np.float32) for _, _, a in self.pipeline(text, voice=voice)])
        wav = path.with_suffix(".wav")
        sf.write(wav, audio, 24_000)
        subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-i", str(wav), "-codec:a", "libmp3lame",
                        "-b:a", "64k", "-ac", "1", str(path)], check=True)
        wav.unlink()


def seconds(path: Path) -> float:
    out = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(path)],
                         capture_output=True, text=True, check=True).stdout
    return round(float(out), 2)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--narration", type=Path, required=True)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--engine", choices=["google", "kokoro"], default="google")
    parser.add_argument("--voice", default=None)
    parser.add_argument("--only", default=None, help="speak one beat only (voice samples)")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    voice = args.voice or {"google": "en-IN-Chirp3-HD-Charon", "kokoro": "am_michael"}[args.engine]
    kokoro = Kokoro() if args.engine == "kokoro" else None

    manifest = []
    facts = json.loads(args.data.read_text(encoding="utf-8"))["facts"]
    for beat in json.loads(args.narration.read_text(encoding="utf-8")):
        if args.only and beat["id"] != args.only:
            continue
        say = spoken(beat["text"].format(**facts), args.engine)
        mp3 = args.out / f"{beat['id']}.mp3"
        google_mp3(say, voice, mp3) if kokoro is None else kokoro.mp3(say, voice, mp3)
        manifest.append({"id": beat["id"], "seconds": seconds(mp3), "said": say})
        print(f"{beat['id']}: {manifest[-1]['seconds']}s")
    (args.out / "manifest.json").write_text(json.dumps({"engine": args.engine, "voice": voice, "beats": manifest},
                                                       indent=1), encoding="utf-8")
    print(f"{voice}: total {round(sum(b['seconds'] for b in manifest) / 60, 1)} min")


if __name__ == "__main__":
    main()
