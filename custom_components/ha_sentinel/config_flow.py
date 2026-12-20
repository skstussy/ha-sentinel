"""Set up the local Sentinel event receiver."""

from pathlib import Path

try:
    import probatio as vol
except ImportError:  # Older Home Assistant releases
    import voluptuous as vol

from homeassistant import config_entries
from homeassistant.core import callback

from . import DOMAIN, bans


class SentinelFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return UnbanFlow()

    async def async_step_user(self, user_input=None):
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()
        if user_input is None:
            return self.async_show_form(step_id="user")
        return self.async_create_entry(title="HA Sentinel", data={})


class UnbanFlow(config_entries.OptionsFlow):
    """Admin options flow. No general-purpose file or unban service."""

    async def async_step_init(self, user_input=None):
        if user_input is None:
            self._path = Path(self.hass.config.path("ip_bans.yaml"))
            try:
                self._ips, self._revision = await self.hass.async_add_executor_job(
                    bans.choices, self._path
                )
            except FileNotFoundError:
                return self.async_abort(reason="no_bans")
            except (OSError, ValueError):
                return self.async_abort(reason="unsupported")
            if not self._ips:
                return self.async_abort(reason="no_bans")
        else:
            self._ip = user_input["address"]
            if self._ip not in self._ips:
                return self.async_abort(reason="changed")
            return await self.async_step_confirm()
        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema({vol.Required("address"): vol.In(self._ips)}),
        )

    async def async_step_confirm(self, user_input=None):
        errors = {}
        if user_input is not None:
            if user_input.get("confirm") is True:
                try:
                    await self.hass.async_add_executor_job(
                        bans.remove_one, self._path, self._ip, self._revision
                    )
                except (OSError, ValueError):
                    return self.async_abort(reason="changed")
                return self.async_create_entry(title="", data={})
            errors["base"] = "confirm_required"
        return self.async_show_form(
            step_id="confirm",
            description_placeholders={"address": self._ip},
            data_schema=vol.Schema({vol.Required("confirm", default=False): bool}),
            errors=errors,
            last_step=True,
        )
