/**
 * Password field with a reveal toggle.
 *
 * Hiding a password by default is right; making it impossible to check what you
 * typed is not. Mistyped passwords are the most common sign-in failure, and on
 * a signup form the cost of getting it wrong is an account you cannot access.
 *
 * The toggle is a real button so it is keyboard reachable, and it announces its
 * state to assistive technology rather than relying on the icon alone.
 */

import { useId, useState } from "react";

export default function PasswordInput({
  value,
  onChange,
  autoComplete = "current-password",
  placeholder,
  required = false,
  invalid = false,
  autoFocus = false,
  id,
  ...props
}) {
  const [revealed, setRevealed] = useState(false);
  const generatedId = useId();
  const inputId = id || generatedId;

  return (
    <div className="password-field">
      <input
        {...props}
        id={inputId}
        className={`input password-input${invalid ? " input-error" : ""}`}
        type={revealed ? "text" : "password"}
        value={value}
        onChange={onChange}
        autoComplete={autoComplete}
        placeholder={placeholder}
        required={required}
        autoFocus={autoFocus}
      />

      <button
        type="button"
        className="password-toggle"
        onClick={() => setRevealed((shown) => !shown)}
        aria-label={revealed ? "Hide password" : "Show password"}
        aria-pressed={revealed}
        // Not part of the form's tab flow on the way in, but still reachable.
        tabIndex={0}
      >
        {revealed ? <EyeOff /> : <Eye />}
      </button>
    </div>
  );
}

function Eye() {
  return (
    <svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor"
         strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M1.5 12S5 5.5 12 5.5 22.5 12 22.5 12 19 18.5 12 18.5 1.5 12 1.5 12Z" />
      <circle cx="12" cy="12" r="3.2" />
    </svg>
  );
}

function EyeOff() {
  return (
    <svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor"
         strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M9.9 5.7A9.9 9.9 0 0 1 12 5.5c7 0 10.5 6.5 10.5 6.5a17 17 0 0 1-3.2 4" />
      <path d="M6.2 7.8A17 17 0 0 0 1.5 12S5 18.5 12 18.5a9.8 9.8 0 0 0 4.2-.9" />
      <path d="M9.8 9.9a3.2 3.2 0 0 0 4.4 4.4" />
      <line x1="3" y1="3" x2="21" y2="21" />
    </svg>
  );
}
