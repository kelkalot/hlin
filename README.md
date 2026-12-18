# anti-artex

anti-artex defends against attacks run by LLM agent frameworks, starting with [ARTEX](https://github.com/BaaRai/ARTEX). It detects an agent-driven attack, slows it, feeds it false leads and contains it, acting only on the systems it protects.

The design is in [DESIGN.md](DESIGN.md). So far the repository holds the first step of it: a [test range](range/README.md) where ARTEX attacks a vulnerable shop on a sealed network while a sensor records the traffic. The detection and response parts are not written yet.

Licensed under Apache-2.0. See [LICENSE](LICENSE).
