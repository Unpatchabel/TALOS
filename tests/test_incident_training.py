import random
import unittest

from core.scenario_engine import LEVELS, MODES, create_exercise, grade_exercise, load_cases


class IncidentTrainingTests(unittest.TestCase):
    def test_case_library_has_sourced_global_cases_at_each_level(self):
        cases = load_cases()
        self.assertEqual({level: sum(c["difficulty"] == level for c in cases) for level in LEVELS},
                         {"Easy": 2, "Medium": 2, "Hard": 2})
        self.assertGreaterEqual(len({c["country"] for c in cases}), 4)
        self.assertTrue(all(c["facts"] and c["source_name"] for c in cases))

    def test_modes_grade_decisions_and_keep_character_scene_separate(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                exercise = create_exercise("Medium", mode, "Threat Hunter", rng=random.Random(4))
                self.assertEqual(len(exercise["questions"]), 1 if mode == "Training" else 3)
                self.assertIn("Threat Hunter", " ".join(exercise["scene"]))
                self.assertNotIn("Threat Hunter", " ".join(exercise["case"]["facts"]))
                answers = [question["answer"] for question in exercise["questions"]]
                self.assertEqual(grade_exercise(exercise, answers)["score"], len(answers))
                with self.assertRaises(ValueError):
                    grade_exercise(exercise, [None] * len(answers))

    def test_repeated_generation_chooses_the_other_case_in_a_level(self):
        first = create_exercise("Easy", "Training", "Student", rng=random.Random(2))
        second = create_exercise("Easy", "Training", "Student",
                                 previous_id=first["case"]["id"], rng=random.Random(2))
        self.assertNotEqual(first["case"]["id"], second["case"]["id"])


if __name__ == "__main__":
    unittest.main()
