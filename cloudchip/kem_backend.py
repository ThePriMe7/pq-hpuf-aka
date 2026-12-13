# Selects the Python or the C ML-KEM implementation.
from cloudchip import mlkem


class PyKem:
    backend = "python"

    def __init__(self, name):
        self.name = name
        self.params = mlkem.PARAMS[name]

    def keygen(self):
        return mlkem.keygen(self.params)

    def encaps(self, ek):
        return mlkem.encaps(self.params, ek)

    def decaps(self, dk, c):
        return mlkem.decaps(self.params, dk, c)


class CKem:
    backend = "c"

    def __init__(self, name):
        self.name = name

    def keygen(self):
        from cloudchip import mlkem_c

        return mlkem_c.keygen(self.name)

    def encaps(self, ek):
        from cloudchip import mlkem_c

        return mlkem_c.encaps(self.name, ek)

    def decaps(self, dk, c):
        from cloudchip import mlkem_c

        return mlkem_c.decaps(self.name, dk, c)


def make_kem(name="ML-KEM-768", backend="python"):
    return {"python": PyKem, "c": CKem}[backend](name)
