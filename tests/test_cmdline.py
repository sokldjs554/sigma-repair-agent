from sigma_repair_agent.variants.cmdline import parse_option, splice, split_commands, stem, tokenize

CMD = r"C:\Windows\System32\cmd.exe"


def test_tokens_keep_their_place_and_quotes() -> None:
    text = 'reg  add "HKLM\\Soft ware\\Run" /v x'
    tokens = tokenize(text)
    assert [t.text for t in tokens] == ["reg", "add", '"HKLM\\Soft ware\\Run"', "/v", "x"]
    assert all(text[t.start : t.end] == t.text for t in tokens)
    assert tokens[2].quoted and tokens[2].bare == "HKLM\\Soft ware\\Run"


def test_escaped_quote_does_not_end_a_quoted_token() -> None:
    tokens = tokenize(r'schtasks /tr "cmd /c start \"\" calc" /f')
    assert [t.text for t in tokens] == ["schtasks", "/tr", r'"cmd /c start \"\" calc"', "/f"]


def test_splice_changes_only_the_chosen_token() -> None:
    text = "reg  add  KEY /v  name "
    tokens = tokenize(text)
    assert splice(text, [(tokens[3], "-v")]) == "reg  add  KEY -v  name "


def test_option_parsing() -> None:
    def parsed(text: str) -> tuple[str, str, str] | None:
        option = parse_option(tokenize(text)[0])
        return (option.char, option.name, option.rest) if option else None

    assert parsed("/f") == ("/", "f", "")
    assert parsed("-EncodedCommand") == ("-", "EncodedCommand", "")
    assert parsed(r"/user:DOM\admin") == ("/", "user", r":DOM\admin")
    # 옵션이 아닌 것: 값, 경로, 음수, 겹친 줄표, 따옴표로 싼 것
    for text in ("REG_DWORD", "/a/b", r"C:\x", "-1", "--headless", '"/f"', "http://x/y"):
        assert parsed(text) is None, text


def test_stem() -> None:
    assert stem(r"C:\Windows\System32\Reg.EXE") == "reg"
    assert stem('"cmd.exe"') == "cmd"
    assert stem("chcp.com") == "chcp"


def test_simple_command_inside_cmd_is_found() -> None:
    commands = split_commands(CMD, '"cmd.exe" /c reg add HKLM\\X /v a /f')
    assert [c.exe for c in commands] == ["cmd", "reg"]
    assert [t.text for t in commands[0].tokens] == ['"cmd.exe"', "/c"]
    assert [t.text for t in commands[1].tokens] == ["reg", "add", "HKLM\\X", "/v", "a", "/f"]
    quoted = split_commands(CMD, 'cmd /c "reg add HKLM\\X /f"')
    assert [t.text for t in quoted[1].tokens] == ["reg", "add", "HKLM\\X", "/f"]


def test_inner_command_with_shell_syntax_is_left_alone() -> None:
    for line in ("cmd /c tasklist | findstr x", "cmd /c a.exe & b.exe", "cmd /c echo %TEMP%"):
        assert [c.exe for c in split_commands(CMD, line)] == ["cmd"], line


def test_arguments_of_a_launched_program_are_not_ours() -> None:
    (command,) = split_commands(r"C:\tools\psexec.exe", "psexec -s cmd /c whoami /priv")
    assert [t.text for t in command.tokens] == ["psexec", "-s"]
