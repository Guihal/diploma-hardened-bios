// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
class FakeJournal final : public IAuthJournal {
 public:
  struct Event {
    HbEventCode code;
    AuthRole role;
    bool adminRights;
    std::uint8_t result;
  };
  std::vector<Event> events;
  HbError failNext = HbError::None;
  int skipEvents = 0;

  HbResult<void> Record(HbEventCode code, AuthRole role, bool adminRights,
                        std::uint8_t result) override
  {
    if (skipEvents > 0) {
      --skipEvents;
    } else if (failNext != HbError::None) {
      const auto error = failNext;
      failNext = HbError::None;
      return HbResult<void>::Fail(error);
    }
    events.push_back(Event { code, role, adminRights, result });
    return HbResult<void>::Ok();
  }

  int Count(HbEventCode code) const
  {
    int total = 0;
    for (const Event& event : events) {
      total += event.code == code ? 1 : 0;
    }
    return total;
  }
};

class FakeClock final : public IAuthClock {
 public:
  std::uint64_t sleptMilliseconds = 0;
  bool failed = false;

  bool WaitSecond() override
  {
    sleptMilliseconds += 1000;
    return !failed;
  }
};

class FakeIo final : public IAuthCredentialIo {
 public:
  struct Input {
    std::string text;
    AuthStatus status;
    bool switchRole = false; // Tab: роль меняется, ввод отклоняется
  };
  std::vector<Input> inputs;
  std::size_t next = 0;
  int delays = 0;
  int delaysAtPrompt = 0;
  bool cancelDelay = false;
  bool loginMode = false;
  AuthRole active = AuthRole::User;
  AuthStatus feedback = AuthStatus::Success;

  void BeginLogin() override { loginMode = true; }

  void SetFeedback(AuthStatus status) override { feedback = status; }

  AuthRole LoginRole(AuthRole fallback) override { return loginMode ? active : fallback; }

  void SwitchLoginRole() override
  {
    if (loginMode) active = active == AuthRole::User ? AuthRole::SecurityAdmin : AuthRole::User;
  }

  AuthStatus ReadSecret(AuthRole role, std::uint8_t* out, std::size_t max,
                        std::size_t& outLength) override
  {
    (void)role;
    delaysAtPrompt = delays;
    outLength = 0;
    if (next >= inputs.size()) {
      return AuthStatus::IdleTimeout;
    }
    const Input& input = inputs[next++];
    if (input.switchRole) {
      active = active == AuthRole::User ? AuthRole::SecurityAdmin : AuthRole::User;
    }
    if (input.status != AuthStatus::Success) {
      return input.status;
    }
    const std::size_t length = input.text.size() < max ? input.text.size() : max;
    std::memcpy(out, input.text.data(), length);
    outLength = length;
    return AuthStatus::Success;
  }


  bool ShowDelay(std::uint32_t remaining) override
  {
    (void)remaining;
    ++delays;
    return cancelDelay;
  }
};

class FakeEntropy final : public IAuthEntropy {
 public:
  std::uint8_t next = 0x10;
  bool unavailable = false;

  HbResult<void> Fill(std::uint8_t* data, std::size_t size) override
  {
    if (unavailable) return HbResult<void>::Fail(HbError::TpmUnavailable);
    for (std::size_t i = 0; i < size; ++i) {
      data[i] = static_cast<std::uint8_t>(next++);
    }
    return HbResult<void>::Ok();
  }
};

} // namespace
