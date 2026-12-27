from cmdrecall import main


def test_main_prints_name(capsys):
    main()
    assert "cmdrecall" in capsys.readouterr().out
