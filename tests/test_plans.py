import importlib
import inspect

import pytest

from cloudchip import plans

NAMES = [n for n, f in inspect.getmembers(plans, inspect.isfunction) if f.__module__ == "cloudchip.plans"]
OPTIONAL = {"torch", "sklearn", "xgboost", "h5py", "snntorch"}


@pytest.mark.parametrize("name", NAMES)
def test_every_task_names_an_existing_function(name):
    tasks = getattr(plans, name)()
    assert tasks and len({t["id"] for t in tasks}) == len(tasks)
    for task in tasks:
        module, function = task["fn"].split(":")
        try:
            target = getattr(importlib.import_module(module), function)
        except ModuleNotFoundError as error:
            if error.name in OPTIONAL:
                pytest.skip(f"optional package missing: {error.name}")
            raise
        inspect.signature(target).bind(**task["kwargs"])
