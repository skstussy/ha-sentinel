"""Exercise the actual config flow, device and entities in an isolated HA Core."""

import asyncio
import shutil
import tempfile
from pathlib import Path

from homeassistant import bootstrap, core, loader
from homeassistant.config_entries import ConfigEntryState
from homeassistant.helpers import entity_registry as er


async def run(path):
    hass = core.HomeAssistant(path)
    loader.async_setup(hass)
    hass.config.skip_pip = True
    try:
        assert await bootstrap.async_from_config_dict(
            {
                "homeassistant": {
                    "latitude": 0,
                    "longitude": 0,
                    "time_zone": "UTC",
                    "country": "US",
                },
                "http": {"server_host": ["127.0.0.1"], "server_port": 18193},
            },
            hass,
        )
        await hass.async_start()
        flow = hass.config_entries.flow
        form = await flow.async_init("ha_sentinel", context={"source": "user"})
        result = await flow.async_configure(form["flow_id"], {})
        entry = result["result"]
        await hass.async_block_till_done()
        assert entry.state is ConfigEntryState.LOADED, entry.state
        entries = er.async_entries_for_config_entry(er.async_get(hass), entry.entry_id)
        assert len(entries) == 18, len(entries)
        key = "sensor.ha_sentinel_failed_logins"
        assert hass.states.get(key).state == "unavailable"
        values = {e.unique_id.removeprefix("ha_sentinel_"): 1 for e in entries}
        values.update(
            failed_logins=37, last_attack="2026-01-01T12:00:00Z", monitoring_online=True
        )
        hass.bus.async_fire(
            "ha_sentinel_snapshot",
            {"values": values, "last": [{"id": 1, "ip": "omitted"}]},
        )
        await hass.async_block_till_done()
        assert hass.states.get(key).state == "37"
        assert hass.states.get(key).attributes["last"] == [{"id": 1}]
        assert (
            hass.states.get("binary_sensor.ha_sentinel_monitoring_online").state == "on"
        )
        assert await hass.config_entries.async_unload(entry.entry_id)
        print(
            "Core config flow, 18 registered entities, availability, snapshot and unload passed"
        )
    finally:
        await hass.async_stop(force=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as path:
        shutil.copytree("custom_components", Path(path) / "custom_components")
        asyncio.run(run(path))
