// AI Security Assistant - client-side chat logic

(function () {
  const chatMessages = document.getElementById("chatMessages");
  const chatForm = document.getElementById("chatForm");
  const chatInput = document.getElementById("chatInput");
  const chatSendBtn = document.getElementById("chatSendBtn");
  const clearChatBtn = document.getElementById("clearChatBtn");

  if (!chatForm) return;

  function getCsrfToken() {
    return document.querySelector('input[name="csrfmiddlewaretoken"]').value;
  }

  function renderMarkdown(text) {
    try {
      return marked.parse(text);
    } catch (e) {
      const div = document.createElement("div");
      div.textContent = text;
      return div.innerHTML;
    }
  }

  function scrollToBottom() {
    chatMessages.scrollTop = chatMessages.scrollHeight;
  }

  function addMessage(role, text, animate) {
    const row = document.createElement("div");
    row.className = `chat-bubble-row ${role === "user" ? "user" : "ai"}`;

    const avatar = document.createElement("div");
    avatar.className = `chat-avatar ${role === "user" ? "user" : "ai"}`;
    avatar.innerHTML = role === "user" ? '<i class="bi bi-person-fill"></i>' : '<i class="bi bi-shield-lock-fill"></i>';

    const wrap = document.createElement("div");
    const bubble = document.createElement("div");
    bubble.className = "chat-bubble";

    if (role === "user") {
      bubble.textContent = text;
    } else {
      bubble.innerHTML = renderMarkdown(text);
      const copyBtn = document.createElement("button");
      copyBtn.className = "chat-copy-btn";
      copyBtn.innerHTML = '<i class="bi bi-clipboard"></i> Copy';
      copyBtn.addEventListener("click", () => {
        navigator.clipboard.writeText(text).then(() => {
          copyBtn.innerHTML = '<i class="bi bi-clipboard-check"></i> Copied!';
          setTimeout(() => { copyBtn.innerHTML = '<i class="bi bi-clipboard"></i> Copy'; }, 1500);
        });
      });
      wrap.appendChild(bubble);
      wrap.appendChild(copyBtn);
      row.appendChild(avatar);
      row.appendChild(wrap);
      chatMessages.appendChild(row);
      scrollToBottom();
      return;
    }

    wrap.appendChild(bubble);
    row.appendChild(avatar);
    row.appendChild(wrap);
    chatMessages.appendChild(row);
    scrollToBottom();
  }

  function addTypingIndicator() {
    const row = document.createElement("div");
    row.className = "chat-bubble-row ai";
    row.id = "typingIndicatorRow";
    row.innerHTML = `
      <div class="chat-avatar ai"><i class="bi bi-shield-lock-fill"></i></div>
      <div class="chat-bubble">
        <span class="typing-dots"><span></span><span></span><span></span></span>
      </div>`;
    chatMessages.appendChild(row);
    scrollToBottom();
  }

  function removeTypingIndicator() {
    const row = document.getElementById("typingIndicatorRow");
    if (row) row.remove();
  }

  async function sendMessage(message) {
    addMessage("user", message);
    chatInput.value = "";
    chatInput.style.height = "auto";
    chatSendBtn.disabled = true;
    addTypingIndicator();

    try {
      const resp = await fetch(window.CHATBOT_SEND_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRFToken": getCsrfToken(),
        },
        body: JSON.stringify({ message }),
      });
      const data = await resp.json();
      removeTypingIndicator();
      addMessage("ai", data.reply || "Sorry, I couldn't process that. Please try again.");
    } catch (err) {
      removeTypingIndicator();
      addMessage("ai", "Something went wrong reaching the AI service. Please try again.");
    } finally {
      chatSendBtn.disabled = false;
      chatInput.focus();
    }
  }

  chatForm.addEventListener("submit", function (e) {
    e.preventDefault();
    const message = chatInput.value.trim();
    if (!message) return;
    sendMessage(message);
  });

  chatInput.addEventListener("keydown", function (e) {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      chatForm.requestSubmit();
    }
  });

  chatInput.addEventListener("input", function () {
    chatInput.style.height = "auto";
    chatInput.style.height = Math.min(chatInput.scrollHeight, 120) + "px";
  });

  document.querySelectorAll(".chat-suggestion-chip").forEach(chip => {
    chip.addEventListener("click", () => {
      chatInput.value = chip.textContent;
      chatForm.requestSubmit();
    });
  });

  clearChatBtn.addEventListener("click", async function () {
    if (!confirm("Clear the entire conversation?")) return;
    try {
      await fetch(window.CHATBOT_CLEAR_URL, {
        method: "POST",
        headers: { "X-CSRFToken": getCsrfToken() },
      });
    } catch (e) { /* ignore network errors on clear */ }
    chatMessages.innerHTML = "";
    addMessage("ai", "Chat cleared. Ask me anything about cybersecurity!");
  });

  // Restore previous session history, if any
  if (window.CHATBOT_HISTORY && window.CHATBOT_HISTORY.length) {
    window.CHATBOT_HISTORY.forEach(turn => {
      addMessage(turn.role === "user" ? "user" : "ai", turn.text);
    });
  }

  scrollToBottom();
})();
