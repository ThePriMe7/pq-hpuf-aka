# Lava process for the graded leaky integrate-and-fire neuron.
import numpy as np
from lava.magma.core.decorator import implements, requires, tag
from lava.magma.core.model.py.model import PyLoihiProcessModel
from lava.magma.core.model.py.ports import PyInPort, PyOutPort
from lava.magma.core.model.py.type import LavaPyType
from lava.magma.core.process.ports.ports import InPort, OutPort
from lava.magma.core.process.process import AbstractProcess
from lava.magma.core.process.variable import Var
from lava.magma.core.resources import CPU
from lava.magma.core.sync.protocols.loihi_protocol import LoihiProtocol


class GradedLIF(AbstractProcess):
    def __init__(self, shape, decay, vth, gmax, levels, bias, first, steps):
        super().__init__(shape=shape, decay=decay, vth=vth, gmax=gmax, levels=levels, bias=bias, first=first, steps=steps)
        self.a_in = InPort(shape=shape)
        self.s_out = OutPort(shape=shape)
        self.v = Var(shape=shape, init=0)


@implements(proc=GradedLIF, protocol=LoihiProtocol)
@requires(CPU)
@tag("floating_pt")
class GradedLIFFloat(PyLoihiProcessModel):
    a_in: PyInPort = LavaPyType(PyInPort.VEC_DENSE, float)
    s_out: PyOutPort = LavaPyType(PyOutPort.VEC_DENSE, float)
    v: np.ndarray = LavaPyType(np.ndarray, float)

    def run_spk(self):
        p = self.proc_params
        a = self.a_in.recv()
        live = p["first"] < self.time_step <= p["first"] + p["steps"]
        v = p["decay"] * self.v + a + (p["bias"] if live else 0.0)
        spike = v > p["vth"]
        level = np.maximum(1.0, np.round(np.clip(v, 0.0, p["gmax"]) / p["gmax"] * p["levels"]))
        self.v = np.where(spike, 0.0, v)
        self.s_out.send(np.where(spike, level, 0.0))


@implements(proc=GradedLIF, protocol=LoihiProtocol)
@requires(CPU)
@tag("fixed_pt")
class GradedLIFFixed(PyLoihiProcessModel):
    a_in: PyInPort = LavaPyType(PyInPort.VEC_DENSE, np.int32, precision=24)
    s_out: PyOutPort = LavaPyType(PyOutPort.VEC_DENSE, np.int32, precision=24)
    v: np.ndarray = LavaPyType(np.ndarray, np.int32, precision=24)

    def run_spk(self):
        p = self.proc_params
        a = self.a_in.recv().astype(np.int64)
        live = p["first"] < self.time_step <= p["first"] + p["steps"]
        d = self.v.astype(np.int64) * (4096 - p["decay"])
        v = np.sign(d) * (np.abs(d) >> 12) + (a << 6) + ((p["bias"] << 6) if live else 0)
        spike = v > (p["vth"] << 6)
        g = p["gmax"] << 6
        level = np.maximum(1, (2 * np.clip(v, 0, g) * p["levels"] + g) // (2 * g))
        self.v = np.where(spike, 0, v).astype(np.int32)
        self.s_out.send(np.where(spike, level, 0).astype(np.int32))
