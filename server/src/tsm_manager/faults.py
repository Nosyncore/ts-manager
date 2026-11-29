"""Falhas injetadas para os testes de recuperação.

Só têm efeito com ``test_faults: true`` na config do Manager e ``TSM_TEST_FAULTS=1`` no
ambiente (a config sem a variável é recusada; a imagem nunca a define). No processo de teste,
``Faults`` é passado diretamente; num Manager iniciado pelos testes, vem da variável
``TSM_MANAGER_FAULTS`` (JSON), por exemplo ``{"crash": "before_update_ref"}`` ou
``{"delay_per_file": 0.5}``.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass, field

TEST_FAULTS_ENV = "TSM_TEST_FAULTS"

POINTS = ("before_update_ref", "during_materialize", "before_record", "after_stage")


class SimulatedCrash(RuntimeError):
    """Interrupção simulada (no processo de teste)."""


@dataclass
class Faults:
    crash: str | None = None
    delay_per_file: float = 0.0
    hard_exit: bool = False  # True: os._exit (processo do Manager); False: exceção
    hits: dict[str, int] = field(default_factory=dict)

    def hit(self, point: str) -> None:
        self.hits[point] = self.hits.get(point, 0) + 1
        if self.crash == point:
            if self.hard_exit:
                os._exit(70)
            raise SimulatedCrash(point)

    def per_file(self) -> None:
        if self.delay_per_file:
            time.sleep(self.delay_per_file)

    @classmethod
    def from_env(cls, enabled: bool, environ: Mapping[str, str] | None = None) -> Faults:
        env = os.environ if environ is None else environ
        raw = env.get("TSM_MANAGER_FAULTS")
        # segunda barreira: a config já recusa test_faults sem a variável
        if not enabled or not raw or env.get(TEST_FAULTS_ENV) != "1":
            return cls()
        data = json.loads(raw)
        return cls(crash=data.get("crash"), delay_per_file=float(data.get("delay_per_file", 0)),
                   hard_exit=True)
