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
        versions = []
        hass.bus.async_listen("ha_sentinel_version", lambda event: versions.append(event.data))
        hass.bus.async_fire(
            "ha_sentinel_snapshot",
            {"values": values, "last": [{"id": 1, "ip": "omitted"}]},
        )
        await hass.async_block_till_done()
        assert versions == [{"version": "2.2.0"}]
        assert hass.states.get(key).state == "37"
        assert hass.states.get(key).attributes["last"] == [{"id": 1}]
        assert (
            hass.states.get("binary_sensor.ha_sentinel_monitoring_online").state == "on"
        )
        # All edits target synthetic files under this disposable Core directory.
        bans = Path(path) / "ip_bans.yaml"
        fixture = (
            "192.0.2.1:\n  banned_at: '2026-01-01T00:00:00+00:00'\n"
            "2001:db8::1:\n  banned_at: '2026-01-02T00:00:00+00:00'\n"
        )
        bans.write_text(fixture)
        options = hass.config_entries.options
        pick = await options.async_init(entry.entry_id)
        assert pick["step_id"] == "init"
        choose = await options.async_configure(
            pick["flow_id"], {"address": "192.0.2.1"}
        )
        assert choose["step_id"] == "confirm"
        refused = await options.async_configure(choose["flow_id"], {"confirm": False})
        assert refused["errors"]["base"] == "confirm_required"
        assert bans.read_text() == fixture
        bans.write_text(fixture + "# concurrent update\n")
        stale = await options.async_configure(choose["flow_id"], {"confirm": True})
        assert stale["reason"] == "changed"
        assert bans.read_text() == fixture + "# concurrent update\n"
        pick = await options.async_init(entry.entry_id)
        await options.async_configure(pick["flow_id"], {"address": "2001:db8::1"})
        done = await options.async_configure(pick["flow_id"], {"confirm": True})
        assert done["type"] == "create_entry"
        assert (
            bans.read_text() == fixture.split("2001:db8")[0] + "# concurrent update\n"
        )
        assert not entry.options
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
