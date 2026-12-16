<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# Sipral for voice-agent APIs

`sipral-agents` joins a SIP phone call to a speech-to-speech service that
talks over a WebSocket, with no framework in between: OpenAI Realtime,
Gemini Live, ElevenLabs Agents, Vapi and Deepgram Voice Agent. Sipral does the SIP, the RTP and the codecs; the service
does the listening, the thinking and the speaking.

- `serve(account, factory)` answers every call to a Sipral account and joins
  it to the provider `factory(call)` returns, one session per call, so one
  process serves many calls at once.
- `AgentCall(call, provider)` is one call joined to one session, for an
  application that answers or places its calls itself: `await run()` until
  either side ends, `await close()` to end both.
- `OpenAIRealtime(model=..., api_key=...)` and `GeminiLive(model=...,
  api_key=...)` take `instructions`, `voice`, a `url` to use instead of the
  vendor's (a proxy, a test server), and a dictionary merged into the
  session's setup for anything else.
- `ElevenLabsAgent(agent_id=..., api_key=...)` talks to an agent configured
  at ElevenLabs, whose input and output formats must both be PCM at
  `sample_rate` (16000 by default); a conversation in another format is
  refused rather than played at the wrong speed. `overrides` and
  `dynamic_variables` go in the conversation's first message, and the
  service's pings are answered.
- `VapiAgent(api_key=..., assistant_id=...)` (or `assistant=` inline)
  creates one Vapi call per SIP call with `POST /call` and a WebSocket
  transport in `pcm_s16le` at 16 kHz, and sends `hangup` when the caller
  hangs up. `call` is merged into the request body.
- `DeepgramAgent(api_key=..., agent=...)` opens a Voice Agent session with
  `linear16` at 24 kHz both ways; `agent` is the `Settings` message's
  `agent` object -- the listen, think and speak providers and models are the
  application's to name -- and `settings` is merged into the message.

## What the core does for every service

- **Rate.** The call's frames are switched to the service's rate with
  `Media.set_app_rate`, so the library converts between the codec and the
  service both ways — G.711 at 8 kHz, G.722 at 16, Opus at 48 — and nothing
  is resampled in Python. Both services run at 24 kHz: OpenAI takes and
  returns PCM at 24 kHz, and Gemini returns 24 kHz and is told the caller's
  audio is 24 kHz in its MIME type.
- **Barge-in.** The agent's audio goes to the call a codec frame at a time,
  in real time, with never more than `send_ahead_ms` (40 ms) queued in the
  call's media. When the service says the caller started speaking (OpenAI's
  `input_audio_buffer.speech_started`) or that it cut its own turn short
  (Gemini's `interrupted`, ElevenLabs' `interruption`, Vapi's
  `user-interrupted`, Deepgram's `UserStartedSpeaking`), what is queued is
  dropped at once -- and ElevenLabs audio numbered before the interruption
  that still arrives after it is dropped too; OpenAI is
  then told how much of its turn the caller heard
  (`conversation.item.truncate`), so the conversation holds what was said
  and not what was generated.
- **Events.** Each `AgentCall` puts `AgentEvent`s on `events`: `CONNECTED`,
  `RECONNECTING`, `USER_SPEECH_STARTED`, `INTERRUPTED`, `TURN_COMPLETE`,
  `TRANSCRIPT` (role and text), `TOOL_CALL`, `TOOL_RESULT` (with its
  `output`, whether it is an `error`, and the `ms` it took), `TRANSFER`,
  `ERROR` and `ENDED` with its reason.
- **Functions.** `tools=` on `AgentCall`, `serve` and `dial` takes the
  functions the agent may call (below); each runs as its own task while the
  conversation goes on, and its answer goes back the way the service takes
  it.
- **Keys.** The keys the caller presses (RFC 4733 events, SIP INFO or
  tones) are gathered until `#` or a pause of `dtmf_gap` seconds (1.5;
  `None` turns it off) and told to the agent as the caller's words --
  "The caller pressed these keys on the phone's keypad: 123#" -- so it can
  take a menu choice or an account number (`DTMF` event; the record counts
  the keys and never keeps them, since they can be a PIN).
- **Turns.** Each of the agent's turns is timed where the caller is, from
  the caller's last frame of speech to the agent's first frame of answer
  going to the call (`TURN_LATENCY`, whichever service answers), and
  `PLAYBACK_DONE` says when the caller has heard a turn to its end.
- **A barge-in guard.** A service takes a cough or the line's noise for
  the caller speaking and cuts the agent off. `barge_in_guard=BargeInGuard(
  min_speech_ms=200, window_ms=600)` stops the agent only once the caller
  has spoken that long within the window; a barge-in with no speech behind
  it is `BARGE_IN_IGNORED`, and the agent goes on. Off by default: the
  service's own detection decides. It needs a service that says when the
  caller starts to speak (OpenAI Realtime, Deepgram, the local agent):
  Gemini Live, ElevenLabs and Vapi say only that the agent was
  interrupted, once they have stopped it, and a guard is refused there.
  OpenAI Realtime also stops generating the answer itself
  (`interrupt_response`), so on it the guard keeps what was already
  received playing to its end, not the rest of the answer.
- **Verdicts.** Just before `ENDED`, `DIAGNOSIS` carries the turns' latency
  (count, median, 95th percentile, longest) and what went wrong in words:
  `caller_not_heard` (one-way audio), `agent_silent`, `slow_turns`,
  `unstable_service`, `service_failed`, `false_barge_ins`,
  `failing_functions`, `poor_network` (from the call's own RTP figures).
- **Reconnection.** A connection that drops while the call is up is opened
  again with exponential backoff (`Backoff`: 0.5 s doubling to 8 s, six
  tries, then the call is hung up). Gemini's `goAway` moves the session to
  a new connection at once, and Gemini sessions resume with the last
  resumption handle the service gave; an OpenAI reconnection is a new
  session, which `CONNECTED` reports with `resumed=False`, as are
  ElevenLabs' and Deepgram's; a Vapi reconnection goes back to the same
  call's WebSocket. A session the service turns down for good -- a format
  or a setting it rejects, a Vapi call it will not create -- ends the call
  at once with the reason `refused` instead of retrying.
- **Ending.** The caller hanging up closes the WebSocket with a normal
  closure; the service closing its side plays the last of its audio and
  hangs up the call.

## Functions the agent calls

```python
from sipral_agents import Tool, ToolError, call_tools, serve

async def balance(arguments: dict, context) -> dict:
    account = arguments["account"]
    if account not in BALANCES:
        raise ToolError(f"there is no account {account}")
    return {"account": account, "balance": BALANCES[account]}

tools = [
    Tool("get_balance", "The balance of an account.", balance,
         {"type": "object", "properties": {"account": {"type": "string"}},
          "required": ["account"]}),
    *call_tools(end_call=True, send_dtmf=True,
                transfer_to={"billing": "sip:200@pbx.example.com"}),
]
await serve(line, factory, tools=tools)
```

A `Tool` is a name, a description the model reads, the JSON Schema of its
arguments and a handler, plain or `async`, given the arguments and a
`ToolContext` (`agent`, `call`, `id`). What it returns is the answer, a
string as it is and anything else as JSON. A handler that raises, or takes
longer than its `timeout` (20 s), is answered with the error as text, so the
model can say so rather than wait: a `ToolError`'s message as it is,
anything else with its exception's name. A function the model asks for that
is not offered, or asks for with arguments that are not a JSON object, is
answered the same way, unrun.

`call_tools` builds the ones that act on the call:

- `end_call` -- the model says goodbye and calls it; the call ends once the
  agent has gone quiet for two seconds, `ENDED` with `agent_hung_up`.
- `send_dtmf` -- presses keys on the far end (`0`-`9`, `*`, `#`, `A`-`D`),
  as RFC 4733 events, or tones where none were negotiated: an agent that
  calls out can work a menu.
- `transfer_call` -- `transfer_to` maps names to SIP addresses, and the
  model sees only the names: nothing else can be reached, whatever a caller
  talks the agent into. Once the agent has said so, the caller is REFERred
  there; a transfer taken ends the call (`ENDED` with `transferred`), and a
  refused one leaves the caller with the agent, a `TRANSFER` event with the
  status saying which.

How each service takes them:

| Service | Declared | Asked | Answered |
|---|---|---|---|
| OpenAI Realtime | `session.tools` | a `function_call` item | `function_call_output`, then `response.create` once the response that asked is done |
| Gemini Live | `setup.tools[].functionDeclarations` | `toolCall` (`toolCallCancellation` cancels) | `toolResponse` |
| Deepgram | added to `agent.think.functions` | `FunctionCallRequest`, the `client_side` ones | `FunctionCallResponse` |
| ElevenLabs | in the agent's configuration, as client tools of the same names | `client_tool_call` | `client_tool_result`, with `is_error` |
| Vapi | in the assistant, as function tools with no server URL | `tool-calls` | an `add-message` system message that asks for a response: Vapi takes a result proper only from a server URL |

## Another service

A service is a `Provider` subclass: `sample_rate`, `url()`, `headers()`,
`open(ws, resuming)` to set the session up, `audio_message(pcm)` for a frame
of the caller's audio, `parse(message)` returning `Audio`, `SpeechStarted`,
`Interrupted`, `TurnComplete`, `Transcript`, `ProviderError`, `GoAway`,
`Reply` (a message to send back at once), `ToolCall` or `ToolCancelled`
values, and optionally `prepare(resuming)` (a request before each
connection, such as creating the call that hands out the WebSocket
address), `barge_in(item, heard_ms)`, `farewell()` (messages before a
closure because the call ended) and `tool_result(call, output, error)` (the
messages that answer a function call; the declared tools are on `tools`). Raising
`SessionRefused` from `prepare` or `open` ends the call with no retry.
Rate, pacing, barge-in, events, reconnection and the end of the call stay
in the core.

## Install

Until 1.2 reaches PyPI, install it from a checkout of this repository:

```sh
pip install ./integrations/agents
```

Python 3.11 or later. The `sipral` wheel carries the native library; a
library built from this repository instead (`cargo build --release -p
sipral-ffi`) is found through `SIPRAL_LIBRARY=target/release`.

## A voice agent in five minutes

From a checkout of this repository, over the `sipral` package from PyPI
(`sipral-opus` to offer Opus first):

```sh
python3 -m pip install sipral websockets
export PYTHONPATH=integrations/agents
python3 -m sipral_agents.demo
```

It prints the address to call; dial it from any softphone on the same
network. With no key the call is answered by a local echo agent, a
WebSocket server in the same process that speaks the OpenAI Realtime
protocol and plays your voice back, so you hear the whole path work --
SIP, RTP, the codec, the rate conversion, the WebSocket session -- without
an account anywhere. With `OPENAI_API_KEY` set, the same command answers
with OpenAI Realtime (`AGENT_MODEL`, `gpt-realtime` by default;
`AGENT_PROMPT` for the instructions).

To take the calls of an extension on your PBX instead of direct ones:

```sh
SIPRAL_AOR=sip:agent@pbx.example.com SIPRAL_REGISTRAR=sip:pbx.example.com \
SIPRAL_REGISTRAR_ADDRESS=203.0.113.10:5060 \
SIPRAL_AUTH_USER=agent SIPRAL_AUTH_PASSWORD=... \
    python -m sipral_agents.demo --port 5070
```

and dial the extension from any phone on the PBX. `--host` picks the
address to listen on. `tests/test_demo.py` places a call to the demo and
checks the caller hears its own tone back.

## A voice agent with no key, on your own machine

`examples/local_agent.py` answers calls with an agent that listens, thinks
and speaks entirely on the machine it runs on: no account, no key, no
service that charges. `LocalAgentServer` runs the three steps behind the
same core as every other connector (`LocalAgent` is its `Provider`):

- **Listening**: whisper.cpp's `whisper-server` (MIT) and the Whisper
  `base.en` model (MIT, 148 MB), over its HTTP `/inference` endpoint
  (`WhisperServer`).
- **Thinking**: Ollama (MIT) and `qwen2.5:1.5b` (Apache-2.0, 986 MB), over
  its HTTP chat API with streaming on (`Ollama`). The reply is spoken a
  sentence at a time, so the first sentence plays while the rest is still
  being written; the first piece ends sooner, at the first comma, colon,
  semicolon or dash after two words or more ("I'm sorry," or "Of course,"),
  so the caller hears the reply begin before its first sentence is
  written. Later pieces stay whole sentences, which the voice says better.
- **Speaking**: Kyutai's Pocket TTS (`PocketVoice`; `pocket-tts` 3.3.0,
  code MIT, weights and voices CC BY 4.0), in the agent's own process. The
  model is loaded once, before the agent takes calls, and kept; each
  sentence then streams into the call in 80 ms pieces as they are made,
  resampled from the model's 24 kHz to the agent's 16 kHz (`Resampler`,
  a windowed-sinc filter in pure Python). The caller hears a sentence
  begin while the rest of it is still being made, and talking over the
  agent stops the model as well as the call's queue. `--language` picks
  Pocket's French, German, Spanish, Portuguese, Italian or Dutch model
  (each has its own default voice) and `--voice` a voice of its catalogue
  or a WAV file to clone; there is no Romanian model. On a Mac without
  Pocket TTS the agent speaks with `say` (`SystemVoice`) and says so in one
  line; elsewhere it stops and says what to install. Any program that reads
  text on its input and writes a 16 kHz WAV file works too
  (`CommandVoice(["prog", "--out", "{out}"])`), started once per sentence.
  Piper is not used: its maintained releases (`piper-tts` 1.3.0 and later)
  are GPL-3.0-or-later, and the older MIT ones phonemise through
  espeak-ng, which is GPL-3.0; Kokoro's published packages bring espeak-ng
  too. Pocket TTS turns text into tokens with SentencePiece, with no
  phonemiser.
- **The end of a turn**: 700 ms of quiet after speech, measured on the
  energy of each 20 ms frame (`EnergyVad`; threshold and timings are
  arguments). The answer does not wait for it: at the first 200 ms of quiet
  (`pause_ms`) the question is transcribed and the reply written and
  spoken, but nothing of it reaches the call, not even the question's
  transcript, until the 700 ms have passed; a caller who speaks again
  before then cancels it unheard, and the answer starts over at the next
  pause, from everything said. A pause in the middle of a sentence, which
  in speech is often 300 to 400 ms, so costs some work and is never
  answered. Speech that starts while the agent talks cancels its turn and
  drops what is still queued in the call.

On a Mac:

```sh
brew install whisper-cpp ollama
curl -LO https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-base.en.bin
whisper-server -m ggml-base.en.bin --host 127.0.0.1 --port 8178 &
ollama serve &
ollama pull qwen2.5:1.5b

cargo build --release -p sipral-ffi
python3 -m pip install websockets cffi './integrations/agents[local]'
export SIPRAL_LIBRARY=target/release PYTHONPATH=integrations/agents:bindings/python
python3 integrations/agents/examples/local_agent.py --port 5070
```

On Linux, add `--extra-index-url https://download.pytorch.org/whl/cpu` to
the `pip install`: without it pip fetches PyTorch's CUDA build and
NVIDIA's runtime libraries, gigabytes the agent does not use and under
NVIDIA's own licence. The `local` extra is `pocket-tts` and what it
requires (about 600 MB installed, most of it PyTorch); the first run
fetches the model's weights and voice from Hugging Face (about 225 MB)
into its cache, and the agent then holds about 1 GB of memory.

It loads the two models, then prints the address to call; a softphone
dials it, hears "Hello, how can I help?" and talks. The same `SIPRAL_*`
variables as the demo put it on a PBX extension. `--model`, `--tts`
(`pocket`, `say`, or `auto`, the default), `--language`, `--voice` and
`--greeting` change the rest; `--end-silence-ms`, `--pause-ms` (0 waits
for the end of the turn) and `--first-clause-words` (0 speaks whole
sentences) the timing of the answer.

The voice is Kyutai's Pocket TTS, under CC BY 4.0: an agent built on
this example that speaks to the public should credit it, for instance
"Voice: Kyutai Pocket TTS (CC BY 4.0)". The default English voice,
`alba`, is Alba MacKenna's, also CC BY 4.0; another language's default
voice, or one picked with `--voice`, has the licence its entry in
`kyutai/tts-voices` or the model card states, and the Expresso and EARS
voices there are for non-commercial use only.

The example plays the caller too. With the agent running, in another
terminal:

```sh
say -o question.wav --data-format=LEI16@16000 "What are your opening hours on Saturday?"
python3 integrations/agents/examples/local_agent.py --ask question.wav \
    --to sip:agent@127.0.0.1:5070 --record heard.wav
```

places a call from a second Sipral stack, says the question after the
greeting, records what comes back and prints how long after the end of
the question the first sound of the answer came. `--barge-in` says the
question again a second into the answer and prints how soon the answer
stopped.

Measured on 8 October 2026 on an Apple M2 with 24 GB, macOS 27, both
stacks on loopback, the machine shared with other work, whisper.cpp 1.9.5
with `base.en`, Ollama 0.40.0 with `qwen2.5:1.5b`, `pocket-tts` 3.3.0
with torch 2.14.1 on Python 3.12, everything already loaded; 6 calls for
each column, the same three questions twice, made with
`say -o qN.wav --data-format=LEI16@16000 "..."` ("What are your opening
hours on Saturday?", "Can I book a table for two tonight?", "How do I
reset my password?") and asked with `--ask`. "Before" is the agent
answering only once the 700 ms of quiet had passed and speaking whole
sentences (`--pause-ms 0 --first-clause-words 0`, load average 7 to 16);
"now" is the defaults (load average 6 to 7). The agent prints the first
five rows for each answer, from the end of the caller's speech; the
asking side prints the sixth, from the end of the question's recording,
which closes on 200 to 280 ms of quiet:

| | Before | Now |
|---|---|---|
| Question transcribed | 825 to 865 ms | 320 to 342 ms |
| First words of the reply from the model | 883 to 960 ms | 405 to 448 ms |
| First audio of the reply ready | 1.21 to 1.58 s | 552 to 801 ms |
| The caller's turn over (700 ms of quiet) | 700 ms | 701 to 706 ms |
| First audio sent to the call | 1.21 to 1.58 s | 702 to 801 ms |
| **First sound heard by the caller, from the end of the question** | **1.08 to 1.61 s** | **622 to 803 ms** |
| The answer stopping once the caller talked over it (1 call) | 0.21 s (that morning) | 0.10 s |

Before, nothing started until the turn was over: the 700 ms of quiet,
then whisper, then the model writing its whole first sentence, then
Pocket's first 80 ms piece. Now whisper and the model work during the
quiet, from its first 200 ms, and the first piece is the reply's first
clause ("I'm sorry," "Of course,"), so in four answers of six the reply
was ready before the turn was over and waited for it; in the other two
the first clause was long ("You can usually find instructions to reset
your password on the website..."). The same defaults gave 574 to 919 ms
and 520 to 724 ms in two more runs of six calls the same afternoon (load
average 6 to 10 and 5 to 15), and the
agent as it was before this change 0.88 to 1.58 s (load average 7 to
10). Load from other work shows: in six calls while it rose to 23 to 43
the caller heard five answers in 0.61 to 1.92 s and one after 8.5 s,
Pocket having taken 5.7 s for its first piece. With macOS's `say` the
caller heard the answer 3.4 to 5.1 s after the question (the same
morning, before this change), most of it `say` itself, a new process for
every sentence that takes about two seconds however short the sentence
is.

The quiet that ends a turn stays 700 ms, so a pause in the middle of a
sentence is not taken for its end: the answer that starts at the pause is
not heard unless the quiet lasts. Four calls asking "Can I book a table
... for two tonight?" with 350 ms and 600 ms of silence after "table"
were each answered once, to the whole question, the answer started at
the pause cancelled when the caller went on; whisper had written that
first half as "Can I book a table?", question mark included, which is
why the end of a turn is not decided on the transcript's punctuation.
Shortening the quiet to 600 ms (`--end-silence-ms 600`) gave 576 to
892 ms, about as fast, since most answers are not ready before 700 ms
anyway; a smart-turn model (Pipecat's Smart Turn v3, BSD-2-Clause,
8 MB) could tell an ending from a pause sooner, but would bring ONNX
Runtime and a model download for no gain while the reply itself takes
that long. Transcribing while the caller still speaks would gain nothing
either: whisper's 120 to 140 ms now run inside the quiet. Asking the
model for a short first sentence in its instructions did not make it
write one. The first question after `ollama serve` starts waits for the
model to load (26 s on 7 October), and Pocket TTS takes seconds to load
(22 s here the first time, weights fetched included), which is why the
example loads both before it takes calls.

`tests/test_local.py` checks the end-of-turn detector and its pauses,
where the reply's first piece ends, and, frame by frame, that an answer
started at a pause sends nothing to the call, not even the question's
transcript, before the turn is over, that speech after the pause cancels
it and is answered once as a whole, and that pauses of 300 and 400 ms
mid-sentence get no reply with the defaults; on a call
between two stacks with stand-ins for the three programs that a question
is transcribed, answered a sentence at a time and heard, that talking over
the answer interrupts it and becomes the next question, and that the
greeting is heard; and with a stand-in for Pocket's model, that it is
loaded once however many sentences and calls there are, that a
sentence's pieces arrive resampled exactly as the whole would be, at the
rate asked for, that closing a sentence early stops the model, that a
streamed answer is heard on a call, and which voice `local_voice` picks
with and without Pocket TTS, on macOS and elsewhere. The resampler is
checked against an ideal tone, for its length, and for filtering out what
an 8 kHz call cannot carry. None of it needs a model or a program.

## Example

```python
import asyncio, os
from sipral import Stack
from sipral.enums import AudioMode
from sipral_agents import OpenAIRealtime, serve

async def main():
    stack = Stack(loop=asyncio.get_running_loop(), audio=AudioMode.APPLICATION)
    account = stack.add_account(
        os.environ["SIPRAL_AOR"], registrar=os.environ["SIPRAL_REGISTRAR"],
        registrar_address=os.environ["SIPRAL_REGISTRAR_ADDRESS"],
        auth_user=os.environ["SIPRAL_AUTH_USER"], auth_password=os.environ["SIPRAL_AUTH_PASSWORD"])
    account.register()
    await serve(account, lambda call: OpenAIRealtime(
        model="gpt-realtime", api_key=os.environ["OPENAI_API_KEY"],
        instructions="You answer the phone. Be brief."))

asyncio.run(main())
```

[`examples/phone_agent.py`](examples/phone_agent.py) is the same agent with
either service, the registration optional and the transcript printed.

## Ready to run: a configuration file

```sh
SALES_SIP_PASSWORD=... SUPPORT_SIP_PASSWORD=... OPENAI_API_KEY=... \
    python -m sipral_agents examples/bridge.toml
```

(`sipral-agents examples/bridge.toml` once the package is installed.) One
stack registers every account the file lists and hands each call to the
agent named for the account it came in on: a WebSocket service through
`AgentCall`, or another SIP address through the SIP bridge
(`sipral_agents.sip_bridge`, which calls the agent, joins the two calls,
forwards digits, passes a transfer the agent asks for on to the PBX and
tells the PBX how the agent's call ended). `--check` reads the file and the
environment, prints each account's route and exits; `--quiet` logs only
warnings. [`examples/bridge.toml`](examples/bridge.toml) is a complete file.

| Table | Keys |
|---|---|
| `[sip]` | `bind_host`, `bind_port`, `media_host` (the address RTP is advertised on), `user_agent`, `codecs`, `invite_limit` (`"voice-agent"` for a trunk's rush of calls), `tls_ca` (authorities for SIP agents over TLS), and `[sip.backoff]` with `first`, `longest`, `jitter`, `attempts` |
| `[[accounts]]` | `aor`, `registrar_address` and `agent` (required); `registrar` (unset, the account does not register), `auth_user`, `auth_password_env`, `display_name`, and `[accounts.machine]` for the calls it places (below) |
| `[agents.NAME]`, `service = "sip"` | `uri` (required), `address` (`host:port`, when the URI's host is not the server), `auth_user` and `auth_password_env` (a digest challenge from the agent), `transfer` (`"refer"` or `"bridge"`), `outcomes` (`"header"` or `"refer"`), `outcome_uris` (a table: outcome = URI), `max_seconds`, `copy_headers` |
| `[agents.NAME]`, any other `service` | `"openai-realtime"`, `"gemini-live"`, `"elevenlabs"`, `"vapi"` or `"deepgram"`, and that class's own arguments, `api_key_env` in place of `api_key`; tables (`session`, `setup`, `overrides`, `agent`, `call`, `settings`) are TOML tables; `tools` (any of `"end_call"`, `"send_dtmf"`) and `[agents.NAME.transfer_to]` (name = SIP address, which offers `transfer_call`); `max_seconds`, `max_tool_calls`, `fallback` and `[agents.NAME.recording]` (below); `barge_in_guard_ms` (the caller's speech that confirms a barge-in, 0 for none) and `dtmf_gap` (0: keys are not told to the agent) |
| `[sip]`, for running it | `max_calls` (calls at once; past it, 503), `drain_seconds` (how long a stop lets calls end, 30) |
| `[records]` | `file` (each call's record appended as a line of JSON), `transcript` (`false` leaves the words out) |
| `[webhook]` | `url`, `secret_env` (signs each request), `timeout` (10 s), `attempts` (3) |
| `[http]` | `port`, `host` (`127.0.0.1`), `token_env` (required off loopback) |
| `[supervisors]` | name = SIP address, and `from`: the account their calls are placed from (the call's own by default) |

No secret goes in the file: every key ending in `_env` names an environment
variable whose value takes the key's place (`api_key_env = "OPENAI_API_KEY"`
becomes `api_key`), a missing variable stops the start with its name, and
an `api_key`, `password` or `auth_password` written in the file is refused.
A call to a SIP account with no agent is answered 404. One stack checks TLS
certificates against one name, so SIP agents over TLS on different hosts
need a bridge each.

### Running it

**Limits.** `max_seconds` hangs a call up once it has lasted that long
(`ENDED` with `time_limit`); `max_tool_calls` answers the functions past it
unrun, so a model in a loop cannot run up a bill. `[sip] max_calls` answers
503 to a call past that many at once, which a PBX or a trunk reads as "try
another".

**A person when the agent fails.** `fallback = "sip:100@pbx.example.com"`
sends the caller there when the agent fails -- the service unreachable
after every retry, the session refused, a fatal error -- instead of hanging
up on them: a `HANDING_OVER` event, a REFER, and `ENDED` with
`handed_over` once it is taken. `AgentCall.hand_over(target)` does the same
on demand, the agent silenced at once.

**Call records.** Each call to a WebSocket agent leaves a record: who
called whom on which account and agent, when it started, connected and
ended and why, the transcript, the functions called (names, errors and
times, never their arguments or answers), interruptions, reconnections,
errors, a transfer, the limits reached, the recording's file, how many keys
were pressed, the turns' latency and the verdicts. `[records]
file` appends each as a line of JSON; `[webhook]` POSTs each to a URL,
signed: `X-Sipral-Timestamp` is the Unix time it was sent and
`X-Sipral-Signature` is `sha256=` and the hex HMAC-SHA256, under the
secret, of the timestamp, a full stop and the body. A failure, a 429 or a
5xx is tried again.

**Recording.** `[agents.NAME.recording]` with `directory` records each call
to its own file, named by when it started and the call's identifier;
`format` is `"wav"` or `"opus"` (Ogg), `layout` `"mixed"` or `"stereo"`
(this end left, the caller right).

**The HTTP port.** `[http] port` opens it on `127.0.0.1` (`host` elsewhere
needs `token_env`, and every request but `/healthz` then carries
`Authorization: Bearer TOKEN`):

| Request | Answer |
|---|---|
| `GET /healthz` | 200 `{"status": "ok", "calls": N, "accounts": {...}}`; 503 with `starting`, `draining` or `unregistered` (an account that registers is not) |
| `GET /metrics` | Prometheus text: calls started, up, ended by reason and refused by why; functions by tool and result, and their time; each turn's latency; reconnections, interruptions, barge-ins ignored, limits, hand-overs, verdicts by code, errors, webhook deliveries; each account's registration |
| `GET /calls` | the calls up, each with the identifier the others take |
| `POST /calls/ID/listen` | `{"supervisor": "NAME"}`: the supervisor is called and hears both sides, mixed; the caller hears nothing of it |
| `POST /calls/ID/hand-over` | `{"supervisor": "NAME"}`: the supervisor takes the call |
| `POST /calls/ID/hangup` | the call ends |

A supervisor is a name from `[supervisors]`, never an address, so the port
cannot be made to call anyone else.

**A clean stop.** SIGTERM or Ctrl-C answers new calls 503 and turns
`/healthz` to `draining`, gives the calls up `drain_seconds` to end, hangs
up the rest, unregisters every account and exits; a second signal stops at
once.

### Calls the agent places, and answering machines

```sh
SALES_SIP_PASSWORD=... OPENAI_API_KEY=... \
    python -m sipral_agents examples/bridge.toml --dial sip:1001@pbx.example.com --from sip:sales@pbx.example.com
```

places one call from the account to the number and prints what became of
it. `sipral_agents.dial(stack, account, target, factory, policy=...)` does
the same from code. The library decides who answered from the first seconds
of audio; a person is joined to the agent at once, and for a machine the
account's policy decides:

```toml
[[accounts]]
aor = "sip:sales@pbx.example.com"
# ...
[accounts.machine]
on_machine = "message"   # "hangup" (the default), "message" or "agent"
on_unknown = "agent"     # or "hangup", when the detector cannot tell
beep_wait_s = 20         # how long to wait for the beep before speaking anyway
max_greeting_ms = 1600   # any of the detector's limits, in milliseconds
```

`"message"` connects the agent at the machine's beep, so that what it says
is recorded from its first word. The outcome is `"human"`, `"machine"`
(hung up), `"message"`, `"machine_agent"`, `"unknown"`, `"unknown_hangup"`
or `"no_answer"`. Only an agent that is a WebSocket service places calls;
a SIP agent places its own.

## LiveKit

[`examples/livekit_bridge.py`](examples/livekit_bridge.py) puts each call
in a LiveKit room as a participant: the caller's voice published as a
track at 48 kHz, the first audio track another participant publishes (a
LiveKit Agents worker, a person in a browser) played to the caller, and
either side leaving ending the other. It needs `pip install livekit
livekit-api` (Apache-2.0), which the package does not depend on, and was
run against `livekit-server --dev` on loopback with a second participant
echoing the caller back.

## Environment variables of the example

| Variable | What it is |
|---|---|
| `SIPRAL_AOR` | the agent's address of record, `sip:agent@example.com` |
| `SIPRAL_REGISTRAR` | the registrar's URI, `sip:example.com`; unset, nothing registers |
| `SIPRAL_REGISTRAR_ADDRESS` | where requests go, `host:port`: the registrar or the outbound proxy |
| `SIPRAL_AUTH_USER`, `SIPRAL_AUTH_PASSWORD` | the digest credentials |
| `SIPRAL_PORT` | the port the example listens on, 5060 by default |
| `AGENT_SERVICE` | `openai` (the default) or `gemini` |
| `AGENT_MODEL` | the service's model name |
| `OPENAI_API_KEY`, `GEMINI_API_KEY` | the service's key |
| `AGENT_URL` | a WebSocket address to use instead of the service's |
| `AGENT_PROMPT` | the instructions, when the default will not do |
| `SIPRAL_LIBRARY` | the native library, or the directory holding it, when it is not the wheel's |

## Tests

```sh
SIPRAL_LIBRARY=target/release PYTHONPATH=integrations/agents:bindings/python \
    python3 -m unittest discover -s integrations/agents/tests -t integrations/agents
```

from the repository's root, in an environment with `websockets` and `cffi`
installed. Two stacks on loopback and, for each service, a local WebSocket
server that speaks its protocol as the vendor's public documentation
describes it (for Vapi, an HTTP server for `POST /call` as well); no network
and no key. They check the session's setup, that a tone the caller sends
comes back through the service at its rate, that a barge-in silences the
agent, that OpenAI's turn is truncated to what was heard, that ElevenLabs'
pings are answered and its stale audio dropped, that a dropped connection
and a `goAway` are recovered (Gemini's resumed, Vapi's back on the same
call), that a session the service refuses ends the call without retries,
and that either side ending ends the other. Each service's functions are
declared, asked and answered in its own messages; `test_tools.py` checks
that an OpenAI answer waits for the response that asked, that a failing,
refusing or silent handler is answered with its error, that `end_call`
hangs up after the goodbye is heard, that `send_dtmf` reaches the far end
as digits, and that `transfer_call` reaches only its named destinations,
refused or taken by a fourth stack. `test_operations.py` checks a call
past its time and function limits, a refused session handed to a person
on a fourth stack, the record, its signed and retried webhook and the
metrics format, and a bridge run from a file with its HTTP port: health,
the call listing, a second call turned away by `max_calls`, a supervisor
called to listen who hears both sides, a hand-over refused, the record in
the file and at the webhook, the recording on disk, and the clean stop. `test_quality.py` checks the
caller's keys reaching the agent with and without `#`, a turn's wait and
its end heard, a noise that does not cut the agent while speech does, each
service's text message, and the verdicts.
`test_runner.py` reads the
example configuration and malformed ones, and starts a bridge from a file
with two accounts -- one to the OpenAI stand-in, one to a SIP agent on a
third stack that echoes -- and checks each caller hears its own agent.
They have not been
run against the vendors' own services. `scripts/check.sh --only agents`
runs them in a virtual environment of its own.

## Licences

This package is under the same terms as Sipral: AGPL-3.0-only, or the
commercial licence. Its one dependency besides `sipral` is `websockets`,
BSD-3-Clause, which needs nothing else. The local agent reaches whisper.cpp
and Ollama as separate programs over HTTP, with the standard library; they
and their models are the user's to install and are not dependencies of the
package. Its voice, Pocket TTS, is the optional `local` extra: MIT code,
weights and voices under CC BY 4.0 fetched by the user at first run, and
nothing of it shipped here; what it requires, and their licences, are in
`THIRD-PARTY-NOTICES.md`.
