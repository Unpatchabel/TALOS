"""Small dataset inspection command: python -m core.attack_reader."""
from core.attack_search import get_technique_count

if __name__ == '__main__':
    print(f'All techniques: {get_technique_count(True)}')
    print(f'Active techniques: {get_technique_count()}')
