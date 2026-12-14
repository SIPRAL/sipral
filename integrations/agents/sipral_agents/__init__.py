# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""Sipral for voice-agent WebSocket APIs: a SIP call joined to OpenAI
Realtime, Gemini Live, ElevenLabs Agents, Vapi, Deepgram Voice Agent or a
local agent with no key, over one core, and a bridge that serves a PBX's
calls from a configuration file."""

from .core import (
    AgentCall,
    AgentEvent,
    AgentEventKind,
    Audio,
    Backoff,
    GoAway,
    Interrupted,
    Limits,
    Provider,
    ProviderError,
    Reply,
    SessionRefused,
    Signal,
    SpeechStarted,
    ToolCall,
    ToolCancelled,
    Transcript,
    TurnComplete,
)
from .deepgram import DeepgramAgent
from .elevenlabs import ElevenLabsAgent
from .gemini_live import GeminiLive
from .local import (
    CommandVoice,
    EnergyVad,
    LocalAgent,
    LocalAgentServer,
    Ollama,
    PocketVoice,
    Resampler,
    SystemVoice,
    WhisperServer,
    local_voice,
)
from .metrics import Metrics
from .openai_realtime import OpenAIRealtime
from .outbound import MachinePolicy, dial
from .quality import BargeInGuard, diagnose
from .records import CallRecord, RecordFile, Webhook
from .serve import ProviderFactory, serve, wait_for_media
from .supervise import listen_in
from .tools import Tool, ToolContext, ToolError, call_tools
from .vapi import VapiAgent

__all__ = [
    "AgentCall",
    "AgentEvent",
    "AgentEventKind",
    "Audio",
    "Backoff",
    "BargeInGuard",
    "CallRecord",
    "CommandVoice",
    "DeepgramAgent",
    "EnergyVad",
    "ElevenLabsAgent",
    "GeminiLive",
    "GoAway",
    "Interrupted",
    "Limits",
    "LocalAgent",
    "LocalAgentServer",
    "MachinePolicy",
    "Metrics",
    "Ollama",
    "OpenAIRealtime",
    "PocketVoice",
    "Provider",
    "ProviderError",
    "ProviderFactory",
    "RecordFile",
    "Reply",
    "Resampler",
    "SessionRefused",
    "Signal",
    "SpeechStarted",
    "SystemVoice",
    "Tool",
    "ToolCall",
    "ToolCancelled",
    "ToolContext",
    "ToolError",
    "Transcript",
    "TurnComplete",
    "VapiAgent",
    "Webhook",
    "WhisperServer",
    "call_tools",
    "diagnose",
    "dial",
    "listen_in",
    "local_voice",
    "serve",
    "wait_for_media",
]
