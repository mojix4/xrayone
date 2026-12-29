package main

import "testing"

func TestSMFolderAdopt(t *testing.T) {
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.ClFolders = []Folder{{ID: "vip", Name: "VIP"}}
	s.Clients["sm-a1"] = &ClientMeta{Email: "sm-a1"}
	s.Clients["sm-b2"] = &ClientMeta{Email: "sm-b2", Folder: "vip"}
	s.Clients["ali"] = &ClientMeta{Email: "ali"}
	s.smFolderAdopt()
	if s.Clients["sm-a1"].Folder != smFolderID || s.Clients["sm-b2"].Folder != "vip" || s.Clients["ali"].Folder != "" {
		t.Fatalf("folders: %q %q %q", s.Clients["sm-a1"].Folder, s.Clients["sm-b2"].Folder, s.Clients["ali"].Folder)
	}
	if len(s.ClFolders) != 2 || s.ClFolders[1].Name != "SubMaster" {
		t.Fatalf("folder list %v", s.ClFolders)
	}
	// renamed folder is kept, not made twice
	s.ClFolders[1].Name = "SM"
	s.Clients["sm-c3"] = &ClientMeta{Email: "sm-c3"}
	s.smFolderAdopt()
	if len(s.ClFolders) != 2 || s.Clients["sm-c3"].Folder != smFolderID {
		t.Fatalf("second run %v", s.ClFolders)
	}
	// nothing to do: no folder made
	s2, _ := OpenStore(t.TempDir())
	s2.Clients["x"] = &ClientMeta{Email: "x"}
	s2.smFolderAdopt()
	if len(s2.ClFolders) != 0 {
		t.Fatal("folder made without sm- clients")
	}
}
