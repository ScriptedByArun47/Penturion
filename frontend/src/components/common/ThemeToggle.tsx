import { useTheme } from "../../theme/ThemeContext";
import { updateUserSettings } from "../../api/settings";

export default function ThemeToggle() {
  const { theme, toggleTheme } = useTheme();

  const onToggle = () => {
    const next = theme === "dark" ? "light" : "dark";
    toggleTheme();
    void updateUserSettings({ appearance: next }).catch(() => {
      /* local preference still persists */
    });
  };

  return (
    <button type="button" className="btn-ghost" onClick={onToggle}>
      {theme === "dark" ? "Light mode" : "Dark mode"}
    </button>
  );
}
